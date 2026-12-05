import base64
import os
import secrets
import ssl
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from ipaddress import ip_address

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from dotenv import dotenv_values, set_key


BASE_DIR = Path(__file__).resolve().parent
ENV_FILE = BASE_DIR / ".env"
CERT_DIR = BASE_DIR / "certs"
LOCAL_DATA = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
CA_DIR = LOCAL_DATA / "KasaLocalCA"
CA_KEY_FILE = CA_DIR / "root-key.pem"
CA_CERT_FILE = CA_DIR / "root.cer"
SERVER_CERT_FILE = CERT_DIR / "localhost.crt"
SERVER_KEY_FILE = CERT_DIR / "localhost-key.pem"


def ensure_environment_file():
    values = dotenv_values(ENV_FILE) if ENV_FILE.exists() else {}
    if not ENV_FILE.exists():
        ENV_FILE.write_text("# Local application settings\n", encoding="ascii")

    secret = values.get("APP_SECRET_KEY")
    if not secret or secret.startswith("replace_"):
        set_key(ENV_FILE, "APP_SECRET_KEY", secrets.token_urlsafe(48))

    encryption_key = values.get("ENCRYPTION_KEY")
    if not encryption_key or encryption_key.startswith("replace_"):
        encryption_key = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
        set_key(ENV_FILE, "ENCRYPTION_KEY", encryption_key)
    else:
        try:
            decoded_key = base64.urlsafe_b64decode(encryption_key)
        except (ValueError, TypeError) as error:
            raise RuntimeError(".env içindeki ENCRYPTION_KEY geçerli base64 değil; mevcut değer korunuyor.") from error
        if len(decoded_key) != 32:
            raise RuntimeError(".env içindeki ENCRYPTION_KEY 32 bayt olmalı; mevcut değer korunuyor.")

    defaults = {
        "APP_ENV": "development",
        "COOKIE_SECURE": "true",
        "DATABASE_PATH": "./passwords.db",
    }
    for key, value in defaults.items():
        if not values.get(key):
            set_key(ENV_FILE, key, value)
    if values.get("COOKIE_SECURE", "").lower() != "true":
        set_key(ENV_FILE, "COOKIE_SECURE", "true")


def load_or_create_ca():
    CA_DIR.mkdir(parents=True, exist_ok=True)
    if CA_KEY_FILE.exists() and CA_CERT_FILE.exists():
        private_key = serialization.load_pem_private_key(CA_KEY_FILE.read_bytes(), password=None)
        certificate = x509.load_der_x509_certificate(CA_CERT_FILE.read_bytes())
        return private_key, certificate

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Kasa Local Development CA")])
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()), critical=False)
        .sign(private_key, hashes.SHA256())
    )
    CA_KEY_FILE.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    CA_CERT_FILE.write_bytes(certificate.public_bytes(serialization.Encoding.DER))
    return private_key, certificate


def create_server_certificate(ca_key, ca_certificate):
    CERT_DIR.mkdir(parents=True, exist_ok=True)
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_certificate.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=397))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ip_address("127.0.0.1")),
                    x509.IPAddress(ip_address("::1")),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    SERVER_KEY_FILE.write_bytes(
        server_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    SERVER_CERT_FILE.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))


def server_certificate_matches_ca(ca_certificate):
    if not SERVER_CERT_FILE.is_file() or not SERVER_KEY_FILE.is_file():
        return False
    try:
        server_certificate = x509.load_pem_x509_certificate(SERVER_CERT_FILE.read_bytes())
        authority_key_id = server_certificate.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value.key_identifier
        ca_subject_key_id = ca_certificate.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        ).value.digest
        subject_alt_names = server_certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
    except (ValueError, x509.ExtensionNotFound):
        return False

    return (
        server_certificate.issuer == ca_certificate.subject
        and authority_key_id == ca_subject_key_id
        and x509.DNSName("localhost") in subject_alt_names
        and x509.IPAddress(ip_address("127.0.0.1")) in subject_alt_names
    )


def trust_local_ca(certificate):
    if os.name != "nt":
        raise RuntimeError("Bu kurulum betiği Windows'un kullanıcı sertifika deposu içindir.")
    trusted = {
        encoded
        for encoded, encoding, _ in ssl.enum_certificates("ROOT")
        if encoding == "x509_asn"
    }
    if certificate.public_bytes(serialization.Encoding.DER) in trusted:
        return
    result = subprocess.run(
        ["certutil", "-user", "-addstore", "-f", "Root", str(CA_CERT_FILE)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(f"Windows kullanıcı sertifika deposuna eklenemedi: {result.stderr.strip()}")


def main():
    ensure_environment_file()
    ca_key, ca_certificate = load_or_create_ca()
    trust_local_ca(ca_certificate)
    if not server_certificate_matches_ca(ca_certificate):
        create_server_certificate(ca_key, ca_certificate)
    print("Yerel HTTPS hazır.")
    print(f"Sertifika: {SERVER_CERT_FILE}")
    print(f"Gizli sertifika anahtarı: {SERVER_KEY_FILE}")
    port = os.environ.get("PORT") or dotenv_values(ENV_FILE).get("PORT") or "5000"
    print(f"Uygulama adresi: https://localhost:{port}")


if __name__ == "__main__":
    main()