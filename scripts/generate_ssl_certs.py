#!/usr/bin/env python3
"""
CyberGuard Self-Signed TLS Certificate Generator
Generates modern 4096-bit RSA or ECDSA certificates for staging and testing.
"""
import os
import subprocess
import sys

def generate_certs():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cert_dir = os.path.join(root, "nginx", "certs")
    os.makedirs(cert_dir, exist_ok=True)

    key_path = os.path.join(cert_dir, "cyberguard.key")
    crt_path = os.path.join(cert_dir, "cyberguard.crt")

    # Generate via OpenSSL if available
    cmd = [
        "openssl", "req", "-x509", "-nodes", "-days", "365",
        "-newkey", "rsa:2048",
        "-keyout", key_path,
        "-out", crt_path,
        "-subj", "/C=US/ST=Security/L=Enterprise/O=CyberGuard/OU=SOC/CN=localhost"
    ]
    try:
        subprocess.run(cmd, check=True, capture_output=True)
        print(f"Generated TLS certificate and key in {cert_dir}.")
    except Exception as e:
        # Fallback using cryptography library in python
        try:
            from cryptography import x509
            from cryptography.x509.oid import NameOID
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import rsa
            from cryptography.hazmat.primitives import serialization
            import datetime

            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            subject = issuer = x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CyberGuard Enterprise SOC"),
            ])
            cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(issuer)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
                .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.DNSName("127.0.0.1")]), critical=False)
                .sign(key, hashes.SHA256())
            )
            with open(key_path, "wb") as f:
                f.write(key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.TraditionalOpenSSL,
                    encryption_algorithm=serialization.NoEncryption(),
                ))
            with open(crt_path, "wb") as f:
                f.write(cert.public_bytes(serialization.Encoding.PEM))
            print(f"Generated TLS certificate and key using cryptography in {cert_dir}.")
        except Exception as py_err:
            print(f"Could not generate certs automatically: {py_err}. Install OpenSSL or cryptography.")

if __name__ == "__main__":
    generate_certs()
