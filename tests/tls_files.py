"""Throwaway TLS certificates for the S.H.I.E.L.D tests, made with openssl.

Tests that need one are skipped, with this reason, when openssl is missing.
"""

import shutil
import subprocess
from pathlib import Path

OPENSSL_SKIP = "the openssl command is not available, so no test certificate can be made"


def openssl_works() -> bool:
    return shutil.which("openssl") is not None


def make_certificate(folder: Path, password: str | None = None) -> tuple[Path, Path]:
    """Make a self-signed certificate and key in `folder`. Returns (certificate, key).

    With `password`, the key is encrypted with it.
    """
    cert, key = folder / "cert.pem", folder / "key.pem"
    command = [
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-days", "1",
        "-subj", "/CN=shield-test", "-keyout", str(key), "-out", str(cert),
    ]  # fmt: skip
    command += ["-passout", f"pass:{password}"] if password else ["-nodes"]
    subprocess.run(command, capture_output=True, timeout=60, check=True)
    return cert, key
