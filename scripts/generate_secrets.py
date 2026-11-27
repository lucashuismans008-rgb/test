#!/usr/bin/env python3
"""
CyberGuard Production Secret Key Generator
Generates high-entropy cryptographic secrets and produces a hardened .env file.
"""
import secrets
import os
import urllib.parse

def generate_strong_secret(length: int = 64) -> str:
    return secrets.token_hex(length // 2)

def generate_password(length: int = 24) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$^*-_=+"
    return "".join(secrets.choice(alphabet) for _ in range(length))

def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env_file = os.path.join(root, ".env")

    secret_key = generate_strong_secret(64)
    db_password = generate_password(24)
    encoded_pw = urllib.parse.quote_plus(db_password)

    env_content = f"""# CyberGuard Enterprise SOC Production Environment
ENVIRONMENT=production
PROJECT_NAME="CyberGuard Enterprise"

# Cryptographic Master Secret
SECRET_KEY={secret_key}
ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=1440

# PostgreSQL 16 Credentials (Encoded)
POSTGRES_USER=cyberguard_user
POSTGRES_PASSWORD={db_password}
POSTGRES_DB=cyberguard_db
DATABASE_URL=postgresql+asyncpg://cyberguard_user:{encoded_pw}@postgres:5432/cyberguard_db

# Redis 7 Cache & Task Queue
REDIS_URL=redis://redis:6379/0

# Defensive SSRF Guard
ALLOW_PRIVATE_IP_SCANS=false

# Threat Intelligence Feed Keys (Optional)
ABUSEIPDB_API_KEY=
VIRUSTOTAL_API_KEY=

# Disaster Recovery & Retention
BACKUP_RETENTION_DAYS=14
SETUP_COMPLETE=false
FORCE_ADMIN_PASSWORD_CHANGE=true
"""

    if os.path.exists(env_file):
        print(f"Warning: {env_file} already exists. Writing to .env.generated instead.")
        env_file = os.path.join(root, ".env.generated")

    with open(env_file, "w", encoding="utf-8") as f:
        f.write(env_content)

    print(f"Production environment configuration written to {env_file}.")
    print("Keep this file secure and never commit it to source control.")

if __name__ == "__main__":
    main()
