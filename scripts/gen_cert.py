"""Create a self-signed HTTPS certificate for local use (no OpenSSL install needed).

    python -m scripts.gen_cert

Equivalent OpenSSL command:
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout certs/server.key \
        -out certs/server.crt -subj "/CN=carebridge.lab" \
        -addext "subjectAltName=DNS:carebridge.lab,DNS:localhost,IP:127.0.0.1"
The browser will warn about a self-signed cert: that is expected for the demo.
"""
import datetime
import ipaddress
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def main() -> None:
    """Generate an RSA-2048 self-signed certificate and key into certs/."""
    out = Path("certs")
    out.mkdir(exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "carebridge.lab")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName(
            [
                x509.DNSName("carebridge.lab"),
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    key_path, crt_path = out / "server.key", out / "server.crt"
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                           serialization.NoEncryption()))
    crt_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    print(f"Wrote {crt_path} and {key_path}. Run: python run.py  ->  https://carebridge.lab:5443")


if __name__ == "__main__":
    main()
