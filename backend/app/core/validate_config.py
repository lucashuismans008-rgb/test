"""
Production Configuration Validator
Validates runtime environment, cryptographic secrets, database URI parameters,
and defensive safeguards prior to serving traffic.
"""
import logging
import os
import urllib.parse
from typing import List, Dict, Any

from app.core.config import settings

logger = logging.getLogger("CyberGuard.ConfigValidator")


def validate_production_configuration() -> Dict[str, Any]:
    """
    Audits the active configuration. Returns a dictionary containing audit findings,
    warnings, and whether the system is compliant for enterprise production deployment.
    """
    findings: List[str] = []
    warnings: List[str] = []
    is_prod = settings.ENVIRONMENT.lower() == "production"

    # 1. SECRET_KEY entropy & default check
    default_dev_key = "cyberguard-enterprise-super-secure-production-secret-key-32chars"
    if settings.SECRET_KEY == default_dev_key:
        msg = "CRITICAL: Default development SECRET_KEY is in use! Set a strong random SECRET_KEY in production."
        if is_prod:
            findings.append(msg)
        else:
            warnings.append(msg)
        logger.warning(msg)
    elif len(settings.SECRET_KEY) < 32:
        findings.append("SECRET_KEY is shorter than 32 characters. Minimum 32-character key required.")

    # 2. Database URL encoding audit
    db_url = settings.DATABASE_URL
    if db_url.startswith("postgresql"):
        try:
            parsed = urllib.parse.urlparse(db_url)
            if parsed.password and ("@" in parsed.password or ":" in parsed.password or "/" in parsed.password):
                # Unencoded special characters in password can break connection parsing
                warnings.append("Database URL password contains raw unencoded special characters; ensure urllib.parse.quote_plus is used.")
        except Exception as e:
            findings.append(f"Invalid DATABASE_URL syntax: {e}")

    # 3. SSRF Safeguards
    if settings.ALLOW_PRIVATE_IP_SCANS:
        msg = "SECURITY WARNING: ALLOW_PRIVATE_IP_SCANS is enabled. Must be FALSE in production to prevent SSRF."
        if is_prod:
            findings.append(msg)
        else:
            warnings.append(msg)

    # 4. Storage directories accessibility
    for path, name in [
        (settings.REPORTS_DIR, "Reports"),
        (settings.UPLOADS_DIR, "Uploads"),
        (settings.BACKUP_DIR, "Backups"),
    ]:
        if not os.path.exists(path):
            try:
                os.makedirs(path, exist_ok=True)
            except Exception as e:
                findings.append(f"Storage directory '{name}' ({path}) cannot be created: {e}")

    is_compliant = len(findings) == 0
    return {
        "is_compliant": is_compliant,
        "environment": settings.ENVIRONMENT,
        "critical_findings": findings,
        "warnings": warnings,
    }
