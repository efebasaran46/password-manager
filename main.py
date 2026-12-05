import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import timedelta
from functools import wraps
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import load_dotenv
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash


BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")
DATABASE_PATH = Path(os.environ.get("DATABASE_PATH", str(BASE_DIR / "passwords.db"))).expanduser()
if not DATABASE_PATH.is_absolute():
    DATABASE_PATH = BASE_DIR / DATABASE_PATH
DATABASE_PATH = str(DATABASE_PATH.resolve())


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("APP_SECRET_KEY"),
        ENCRYPTION_KEY=os.environ.get("ENCRYPTION_KEY"),
        DATABASE=DATABASE_PATH,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get(
            "COOKIE_SECURE",
            "true" if os.environ.get("APP_ENV", "").lower() == "production" else "false",
        ).lower() == "true",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        MAX_CONTENT_LENGTH=16 * 1024,
    )
    if test_config:
        app.config.update(test_config)

    if not app.config["SECRET_KEY"]:
        raise RuntimeError("APP_SECRET_KEY ortam değişkeni tanımlanmalıdır.")
    try:
        encryption_key = base64.urlsafe_b64decode(app.config["ENCRYPTION_KEY"] or "")
    except (ValueError, TypeError) as error:
        raise RuntimeError("ENCRYPTION_KEY geçerli base64 biçiminde olmalıdır.") from error
    if len(encryption_key) != 32:
        raise RuntimeError("ENCRYPTION_KEY, base64 kodlanmış 32 bayt olmalıdır.")
    app.config["ENCRYPTION_KEY_BYTES"] = encryption_key
    dummy_password_hash = generate_password_hash("not-a-real-user-password")

    @contextmanager
    def connect_db():
        connection = sqlite3.connect(app.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize_database():
        Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
        with connect_db() as connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS password (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    username TEXT NOT NULL,
                    password TEXT NOT NULL,
                    platform TEXT NOT NULL
                )"""
            )
            columns = {row["name"] for row in connection.execute("PRAGMA table_info(password)")}
            if "user_id" not in columns:
                connection.execute(
                    "ALTER TABLE password ADD COLUMN user_id INTEGER REFERENCES users(id) ON DELETE CASCADE"
                )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS login_attempts (
                    address_hash TEXT NOT NULL,
                    attempted_at INTEGER NOT NULL
                )"""
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS password_user_id_idx ON password(user_id)"
            )

    initialize_database()

    def csrf_token():
        token = session.get("csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["csrf_token"] = token
        return token

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def load_user_and_check_csrf():
        user_id = session.get("user_id")
        g.user = None
        if user_id is not None:
            with connect_db() as connection:
                g.user = connection.execute(
                    "SELECT id, username FROM users WHERE id = ?", (user_id,)
                ).fetchone()
            if g.user is None:
                session.clear()

        if request.method == "POST":
            submitted_token = request.form.get("csrf_token", "")
            expected_token = session.get("csrf_token", "")
            if not expected_token or not hmac.compare_digest(submitted_token, expected_token):
                abort(400, description="İstek doğrulanamadı. Sayfayı yenileyip tekrar deneyin.")

    @app.after_request
    def add_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; script-src 'self'; "
            "img-src 'self' data:; form-action 'self'; base-uri 'none'; "
            "frame-ancestors 'none'; object-src 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        if app.config["SESSION_COOKIE_SECURE"]:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    def login_required(view):
        @wraps(view)
        def wrapped_view(**kwargs):
            if g.user is None:
                return redirect(url_for("login"))
            return view(**kwargs)

        return wrapped_view

    def encrypt_value(value, user_id, field_name):
        nonce = os.urandom(12)
        associated_data = f"password:{user_id}:{field_name}".encode("utf-8")
        encrypted = AESGCM(app.config["ENCRYPTION_KEY_BYTES"]).encrypt(
            nonce, value.encode("utf-8"), associated_data
        )
        return base64.urlsafe_b64encode(nonce + encrypted).decode("ascii")

    def decrypt_value(value, user_id, field_name):
        payload = base64.urlsafe_b64decode(value.encode("ascii"))
        associated_data = f"password:{user_id}:{field_name}".encode("utf-8")
        return AESGCM(app.config["ENCRYPTION_KEY_BYTES"]).decrypt(
            payload[:12], payload[12:], associated_data
        ).decode("utf-8")

    def client_address_hash():
        address = request.remote_addr or "unknown"
        return hmac.new(app.config["SECRET_KEY"].encode(), address.encode(), hashlib.sha256).hexdigest()

    @app.route("/kayit", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            if not re.fullmatch(r"[A-Za-z0-9_]{3,40}", username):
                flash("Kullanıcı adı 3-40 karakter olmalı; harf, rakam ve alt çizgi kullanılabilir.", "error")
            elif len(password) < 12:
                flash("Ana parolanız en az 12 karakter olmalı.", "error")
            elif len(password) > 1024:
                flash("Ana parola çok uzun.", "error")
            else:
                try:
                    with connect_db() as connection:
                        connection.execute(
                            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                            (username, generate_password_hash(password)),
                        )
                    flash("Hesabınız oluşturuldu. Giriş yapabilirsiniz.", "success")
                    return redirect(url_for("login"))
                except sqlite3.IntegrityError:
                    flash("Bu kullanıcı adı zaten kullanımda.", "error")
        return render_template("kayit.html")

    @app.route("/giris", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            address_hash = client_address_hash()
            with connect_db() as connection:
                connection.execute(
                    "DELETE FROM login_attempts WHERE attempted_at < strftime('%s','now') - 900"
                )
                attempts = connection.execute(
                    """SELECT COUNT(*) FROM login_attempts
                       WHERE address_hash = ? AND attempted_at >= strftime('%s','now') - 900""",
                    (address_hash,),
                ).fetchone()[0]
                if attempts >= 10:
                    abort(429, description="Çok fazla başarısız giriş. 15 dakika sonra tekrar deneyin.")
                user = connection.execute(
                    "SELECT id, username, password_hash FROM users WHERE username = ?",
                    (request.form.get("username", "").strip(),),
                ).fetchone()
                valid_password = check_password_hash(
                    user["password_hash"] if user else dummy_password_hash,
                    request.form.get("password", ""),
                )
                if user and valid_password:
                    connection.execute("DELETE FROM login_attempts WHERE address_hash = ?", (address_hash,))
                    session.clear()
                    session["user_id"] = user["id"]
                    session.permanent = True
                    return redirect(url_for("index"))
                connection.execute(
                    "INSERT INTO login_attempts (address_hash, attempted_at) VALUES (?, strftime('%s','now'))",
                    (address_hash,),
                )
            flash("Kullanıcı adı veya parola hatalı.", "error")
        return render_template("giris.html")

    @app.post("/cikis")
    @login_required
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/hesap_sil", methods=["GET", "POST"])
    @login_required
    def delete_account():
        if request.method == "POST":
            with connect_db() as connection:
                user = connection.execute(
                    "SELECT password_hash FROM users WHERE id = ?", (g.user["id"],)
                ).fetchone()
                password_is_valid = user is not None and check_password_hash(
                    user["password_hash"], request.form.get("current_password", "")
                )
                if password_is_valid:
                    connection.execute("DELETE FROM users WHERE id = ?", (g.user["id"],))

            if not password_is_valid:
                flash("Ana parola doğrulanamadı; hesabın silinmedi.", "error")
                return render_template("hesap_sil.html")

            session.clear()
            flash("Hesabın ve tüm kasa kayıtların kalıcı olarak silindi.", "success")
            return redirect(url_for("login"))

        return render_template("hesap_sil.html")

    @app.get("/")
    @login_required
    def index():
        with connect_db() as connection:
            rows = connection.execute(
                "SELECT id, username, password, platform FROM password WHERE user_id = ? ORDER BY id DESC",
                (g.user["id"],),
            ).fetchall()
        entries = [
            {
                "id": row["id"],
                "username": decrypt_value(row["username"], g.user["id"], "username"),
                "password": decrypt_value(row["password"], g.user["id"], "password"),
                "platform": decrypt_value(row["platform"], g.user["id"], "platform"),
            }
            for row in rows
        ]
        return render_template("index.html", data=entries, user=g.user)

    @app.route("/sifre_goster", methods=["GET"])
    @login_required
    def show_add_form():
        return render_template("sifre_gonder.html")

    @app.get("/sifre_uret")
    @login_required
    def password_generator():
        return render_template("sifre_uret.html", user=g.user)

    @app.post("/sifre_ekle")
    @login_required
    def add_password():
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        platform = request.form.get("platform", "").strip()
        if not username or not password or not platform:
            abort(400, description="Tüm alanlar doldurulmalıdır.")
        if any(len(value) > 500 for value in (username, password, platform)):
            abort(400, description="Alanlar en fazla 500 karakter olabilir.")
        with connect_db() as connection:
            connection.execute(
                "INSERT INTO password (user_id, username, password, platform) VALUES (?, ?, ?, ?)",
                (
                    g.user["id"],
                    encrypt_value(username, g.user["id"], "username"),
                    encrypt_value(password, g.user["id"], "password"),
                    encrypt_value(platform, g.user["id"], "platform"),
                ),
            )
        return redirect(url_for("index"))

    @app.post("/sifre_sil/<int:entry_id>")
    @login_required
    def delete_password(entry_id):
        with connect_db() as connection:
            connection.execute(
                "DELETE FROM password WHERE id = ? AND user_id = ?",
                (entry_id, g.user["id"]),
            )
        return redirect(url_for("index"))

    return app


app = create_app()
App = app


if __name__ == "__main__":
    cert_path = Path(os.environ.get("SSL_CERT_FILE", BASE_DIR / "certs" / "localhost.crt")).expanduser()
    key_path = Path(os.environ.get("SSL_KEY_FILE", BASE_DIR / "certs" / "localhost-key.pem")).expanduser()
    if not cert_path.is_absolute():
        cert_path = BASE_DIR / cert_path
    if not key_path.is_absolute():
        key_path = BASE_DIR / key_path
    if not cert_path.is_file() or not key_path.is_file():
        raise RuntimeError("HTTPS sertifikası yok. Önce 'python setup_local_https.py' komutunu çalıştırın.")
    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("PORT", "5000")),
        debug=False,
        ssl_context=(str(cert_path), str(key_path)),
    )