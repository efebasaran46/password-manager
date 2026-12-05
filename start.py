import subprocess
import sys
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent


def run_script(script_name):
    script_path = BASE_DIR / script_name
    if not script_path.is_file():
        raise FileNotFoundError(f"Gerekli dosya bulunamadı: {script_path.name}")

    subprocess.run(
        [sys.executable, str(script_path)],
        cwd=BASE_DIR,
        check=True,
    )


if __name__ == "__main__":
    run_script("setup_local_https.py")
    run_script("main.py")