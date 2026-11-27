"""
Cryptographic secret-at-rest utilities for CyberGuard.
Encrypts organization integration API keys, TOTP secrets, and agent command keys
using authenticated symmetric encryption (Fernet AES-128-CBC + HMAC-SHA256).
"""
import base64
import hashlib
import os
import logging
from typing import Optional
from cryptography.fernet import Fernet, InvalidToken
from app.core.config import settings

logger = logging.getLogger("CyberGuard.Crypto")

_PREFIX = "enc:v1:"


def _derive_fernet(key_str: str) -> Fernet:
    digest = hashlib.sha256(f"cyberguard-kms-v1:{key_str}".encode("utf-8")).digest()
    key = base64.urlsafe_b64encode(digest)
    return Fernet(key)


def _get_fernet() -> Fernet:
    raw_secret = os.getenv("CYBERGUARD_ENCRYPTION_KEY")
    is_prod = settings.ENVIRONMENT.lower() in ("production", "prod")
    if is_prod and not raw_secret:
        logger.warning(
            "SECURITY WARNING: Dedicated CYBERGUARD_ENCRYPTION_KEY not set in production. "
            "Falling back to SECRET_KEY. Configure a dedicated encryption key."
        )
    return _derive_fernet(raw_secret or settings.SECRET_KEY)


def encrypt_secret(plaintext: Optional[str]) -> str:
    """Encrypts a sensitive value before storing it in the database."""
    if not plaintext:
        return ""
    if plaintext.startswith(_PREFIX):
        return plaintext
    token = _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")
    return f"{_PREFIX}{token}"


def decrypt_secret(ciphertext: Optional[str]) -> str:
    """
    Decrypts an encrypted secret; supports safe rotation if CYBERGUARD_ENCRYPTION_KEY_OLD is set.
    Transparently returns legacy plaintext if unprefixed.
    """
    if not ciphertext:
        return ""
    if not ciphertext.startswith(_PREFIX):
        return ciphertext
    token = ciphertext[len(_PREFIX):].encode("utf-8")
    try:
        return _get_fernet().decrypt(token).decode("utf-8")
    except InvalidToken:
        # Check fallback key for safe zero-downtime key rotation
        old_key = os.getenv("CYBERGUARD_ENCRYPTION_KEY_OLD")
        if old_key:
            try:
                old_fernet = _derive_fernet(old_key)
                return old_fernet.decrypt(token).decode("utf-8")
            except InvalidToken:
                pass
        logger.error("Failed to decrypt secret: Invalid cryptographic token or mismatched key.")
        return ""


def mask_secret(secret: Optional[str]) -> str:
    """Returns a non-sensitive masked preview such as '****a1b2' for UI display."""
    raw = decrypt_secret(secret)
    if not raw:
        return ""
    if len(raw) <= 4:
        return "*" * len(raw)
    return f"{'*' * min(12, len(raw) - 4)}{raw[-4:]}"
