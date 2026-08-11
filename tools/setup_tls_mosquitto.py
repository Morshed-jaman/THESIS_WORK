from __future__ import annotations

import ipaddress
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CERT_DIR = PROJECT_ROOT / "certs"
MOSQUITTO_TLS_CONF = PROJECT_ROOT / "mosquitto_tls.conf"


def _import_crypto():
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

        return x509, hashes, serialization, rsa, ExtendedKeyUsageOID, NameOID
    except ImportError:
        print("Python cryptography library is not installed.")
        print("Install it with:")
        print("python -m pip install cryptography")
        print()
        print("Then rerun:")
        print("python tools/setup_tls_mosquitto.py")
        sys.exit(1)


def _write_pem(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    print(f"Wrote {path}")


def _write_private_key(path: Path, key, serialization) -> None:
    _write_pem(
        path,
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )


def _write_certificate(path: Path, cert, serialization) -> None:
    _write_pem(path, cert.public_bytes(serialization.Encoding.PEM))


def _write_csr(path: Path, csr, serialization) -> None:
    _write_pem(path, csr.public_bytes(serialization.Encoding.PEM))


def _windows_path(path: Path) -> str:
    return str(path.resolve())


def generate_certificates() -> None:
    x509, hashes, serialization, rsa, ExtendedKeyUsageOID, NameOID = _import_crypto()

    CERT_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Using certificate directory: {CERT_DIR}")

    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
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
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]
    )
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]
    )
    server_csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(server_name)
        .add_extension(san, critical=False)
        .sign(server_key, hashes.SHA256())
    )
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_csr.subject)
        .issuer_name(ca_cert.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    _write_private_key(CERT_DIR / "ca.key", ca_key, serialization)
    _write_certificate(CERT_DIR / "ca.crt", ca_cert, serialization)
    _write_private_key(CERT_DIR / "server.key", server_key, serialization)
    _write_csr(CERT_DIR / "server.csr", server_csr, serialization)
    _write_certificate(CERT_DIR / "server.crt", server_cert, serialization)


def write_mosquitto_config() -> None:
    lines = [
        "listener 8883",
        f"cafile {_windows_path(CERT_DIR / 'ca.crt')}",
        f"certfile {_windows_path(CERT_DIR / 'server.crt')}",
        f"keyfile {_windows_path(CERT_DIR / 'server.key')}",
        "require_certificate false",
        "allow_anonymous true",
        "",
    ]
    MOSQUITTO_TLS_CONF.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {MOSQUITTO_TLS_CONF}")


def print_next_steps() -> None:
    print()
    print("TLS certificate setup complete.")
    print()
    print("Next commands:")
    print("powershell -ExecutionPolicy Bypass -File tools/start_mosquitto_plain.ps1")
    print("powershell -ExecutionPolicy Bypass -File tools/start_mosquitto_tls.ps1")
    print(
        "python tools/tls_vs_hybrid_prototype_benchmark.py "
        "--broker 127.0.0.1 --plain-port 1883 --tls-port 8883 "
        "--topic medical/vitals --iters 10 --tls-ca-cert certs/ca.crt"
    )


def main() -> None:
    generate_certificates()
    write_mosquitto_config()
    print_next_steps()


if __name__ == "__main__":
    main()
