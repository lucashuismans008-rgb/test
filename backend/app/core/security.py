from datetime import datetime, timedelta, timezone
from typing import Optional, Union, Any, Dict
import hashlib
import hmac
import json
import secrets
import uuid
import logging
from jose import jwt, JWTError
from passlib.context import CryptContext
import pyotp
import ipaddress
import socket
from urllib.parse import urlparse
from app.core.config import settings

logger = logging.getLogger("CyberGuard.Security")

_INSECURE_DEFAULT_KEYS = {
    "cyberguard-enterprise-super-secure-production-secret-key-32chars",
    "changeme",
    "secret",
}
if settings.SECRET_KEY in _INSECURE_DEFAULT_KEYS:
    logger.warning(
        "SECURITY WARNING: CyberGuard is using the default development SECRET_KEY. "
        "Set a unique strong SECRET_KEY environment variable before production deployment."
    )

# Password hashing with Argon2
pwd_context = CryptContext(
    schemes=["argon2", "bcrypt"],
    deprecated="auto"
)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)

def create_access_token(
    subject: Union[str, Any],
    expires_delta: Optional[timedelta] = None,
    token_version: int = 1,
    role: Optional[str] = None,
) -> str:
    now = datetime.now(timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode: Dict[str, Any] = {
        "exp": expire,
        "iat": now,
        "jti": uuid.uuid4().hex,
        "tv": token_version,
        "sub": str(subject),
    }
    if role:
        to_encode["role"] = role
    encoded_jwt = jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    return encoded_jwt

def decode_access_token(token: str) -> Optional[dict]:
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        return payload
    except JWTError:
        return None


# --- Agent Authentication & Command Signing (HMAC-SHA256) ---

def hash_agent_token(raw_token: str) -> str:
    """Derives deterministic keyed SHA-256 digest for per-endpoint bearer token verification."""
    return hashlib.sha256(f"cg-agent-tok:{raw_token}".encode("utf-8")).hexdigest()


def verify_agent_token(raw_token: str, stored_hash: str) -> bool:
    if not raw_token or not stored_hash:
        return False
    return hmac.compare_digest(hash_agent_token(raw_token), stored_hash)


def canonical_command_bytes(
    command_id: str,
    endpoint_id: int,
    command_type: str,
    payload: Dict[str, Any],
    nonce: str,
    issued_at: str,
    expires_at: str,
) -> bytes:
    envelope = {
        "command_id": command_id,
        "endpoint_id": endpoint_id,
        "command_type": command_type,
        "payload": payload or {},
        "nonce": nonce,
        "issued_at": issued_at,
        "expires_at": expires_at,
    }
    return json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_agent_command(
    signing_key: str,
    command_id: str,
    endpoint_id: int,
    command_type: str,
    payload: Dict[str, Any],
    nonce: str,
    issued_at: str,
    expires_at: str,
) -> str:
    """Produces an HMAC-SHA256 signature over the canonical command envelope."""
    msg = canonical_command_bytes(command_id, endpoint_id, command_type, payload, nonce, issued_at, expires_at)
    return hmac.new(signing_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_agent_command_signature(
    signing_key: str,
    command_id: str,
    endpoint_id: int,
    command_type: str,
    payload: Dict[str, Any],
    nonce: str,
    issued_at: str,
    expires_at: str,
    signature: str,
) -> bool:
    if not signing_key or not signature:
        return False
    expected = sign_agent_command(signing_key, command_id, endpoint_id, command_type, payload, nonce, issued_at, expires_at)
    return hmac.compare_digest(expected, signature)

# TOTP MFA helpers
def generate_totp_secret() -> str:
    return pyotp.random_base32()

def get_totp_uri(secret: str, user_email: str) -> str:
    return pyotp.totp.TOTP(secret).provisioning_uri(name=user_email, issuer_name="CyberGuard")

def verify_totp(secret: str, token: str) -> bool:
    totp = pyotp.TOTP(secret)
    return totp.verify(token, valid_window=1)

# SSRF and Scope Protection
BLOCKED_IP_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.88.99.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    # IPv6
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00:ec2::254/128"), # AWS IPv6 metadata
]

# Cloud metadata and internal hostnames
BLOCKED_HOSTNAMES = {
    "localhost", "127.0.0.1", "::1", "0.0.0.0",
    "metadata.google.internal", "169.254.169.254",
    "100.100.100.200", # Alibaba Cloud metadata
    "instance-data",
}

BLOCKED_INTERNAL_SUFFIXES = (
    ".internal", ".local", ".corp", ".lan", ".home", ".onion"
)

def is_ip_private_or_restricted(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return any(ip in net for net in BLOCKED_IP_NETWORKS)
    except ValueError:
        return True

def validate_target_url(target: str, allow_private: bool = False) -> tuple[bool, str, Optional[str]]:
    """
    Validates target URL or hostname against SSRF, DNS rebinding, cloud metadata, and disallowed schemes.
    Returns (is_valid, message, resolved_ip).
    """
    if not target or not isinstance(target, str):
        return False, "Target cannot be empty", None
    
    target_clean = target.strip()

    # Check scheme if explicitly specified
    if "://" in target_clean:
        parsed = urlparse(target_clean)
        if parsed.scheme.lower() not in ("http", "https"):
            return False, f"Scheme '{parsed.scheme}' is not supported. Use http or https.", None
        hostname = parsed.hostname
    else:
        # Bare hostname or domain
        hostname = target_clean.split("/")[0].split(":")[0]
    
    if not hostname:
        return False, "Invalid target hostname", None

    host_low = hostname.lower()
    # Check loopback & internal metadata hostnames directly
    if not allow_private:
        if host_low in BLOCKED_HOSTNAMES or any(host_low.endswith(sfx) for sfx in BLOCKED_INTERNAL_SUFFIXES):
            return False, f"Restricted internal or metadata host '{hostname}' blocked by SSRF guard", "127.0.0.1"

    # Resolve ALL IP addresses (IPv4 & IPv6) to mitigate multi-record / DNS rebinding bypasses
    try:
        ip_info = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        if not ip_info:
            return False, f"Could not resolve hostname: {hostname}", None
        resolved_ips = list(dict.fromkeys(info[4][0] for info in ip_info))
        resolved_ip = resolved_ips[0]
    except Exception as e:
        return False, f"DNS resolution failed for {hostname}: {str(e)}", None

    if not allow_private:
        for ip_candidate in resolved_ips:
            if is_ip_private_or_restricted(ip_candidate):
                return (
                    False,
                    f"Destination {hostname} ({ip_candidate}) resolves to private, link-local or reserved network space.",
                    ip_candidate,
                )

    return True, "Target validation passed", resolved_ip
