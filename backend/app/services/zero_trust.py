"""
Zero Trust Security Engine – Phase 6
Evaluates device trust scores, session risk and access policy decisions.
Every access decision is logged and auditable.
"""
from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.models.entities import (
    ZeroTrustDevice, ZeroTrustSession, ZeroTrustAccessPolicy,
    ZeroTrustTrustLevel, UserRole
)

logger = logging.getLogger("CyberGuard.ZeroTrust")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _clamp(value: int, lo: int = 0, hi: int = 100) -> int:
    return max(lo, min(hi, value))


# ─────────────────────── trust score calculation ────────────────────────────

def calculate_device_trust_score(device_data: Dict, endpoint_data: Optional[Dict] = None) -> int:
    """
    Calculate a 0-100 trust score for a device based on compliance indicators.

    Factors (additive starting from 40 baseline):
    - Defender enabled                 +15
    - Firewall enabled                 +10
    - OS up to date (no critical vuln) +10
    - MFA registered                   +10
    - No recent high alerts            +10
    - Known device fingerprint         +5
    Deductions:
    - Defender disabled                -20
    - Firewall disabled                -15
    - Active isolation                 -30
    - Has critical vulnerabilities     -20
    """
    score = 40  # baseline

    compliance = device_data.get("compliance_checks", {})

    if compliance.get("defender_enabled", False):
        score += 15
    else:
        score -= 20

    if compliance.get("firewall_enabled", False):
        score += 10
    else:
        score -= 15

    if compliance.get("os_updated", False):
        score += 10

    if compliance.get("mfa_registered", False):
        score += 10

    if not compliance.get("has_recent_alerts", False):
        score += 10

    if compliance.get("known_fingerprint", False):
        score += 5

    if endpoint_data:
        if endpoint_data.get("is_isolated", False):
            score -= 30
        risk_score = endpoint_data.get("risk_score", 0)
        if risk_score >= 80:
            score -= 20
        elif risk_score >= 50:
            score -= 10

    return _clamp(score)


def _trust_level_from_score(score: int) -> ZeroTrustTrustLevel:
    if score >= 70:
        return ZeroTrustTrustLevel.TRUSTED
    if score >= 40:
        return ZeroTrustTrustLevel.CONDITIONAL
    return ZeroTrustTrustLevel.UNTRUSTED


def calculate_session_risk(
    session_data: Dict,
    device_trust_score: int,
    is_mfa_verified: bool,
) -> Dict:
    """Return risk_score (0-100) and list of risk_factors."""
    risk = 0
    factors: List[str] = []

    if not is_mfa_verified:
        risk += 25
        factors.append("MFA not verified")

    if device_trust_score < 40:
        risk += 30
        factors.append(f"Low device trust score ({device_trust_score})")
    elif device_trust_score < 70:
        risk += 10
        factors.append(f"Conditional device trust ({device_trust_score})")

    # New IP not seen before
    if session_data.get("new_ip", False):
        risk += 15
        factors.append("New IP address not previously observed")

    # Off-hours access
    hour = utc_now().hour
    if hour < 6 or hour > 22:
        risk += 10
        factors.append("Access outside normal business hours (UTC)")

    if session_data.get("failed_logins_before", 0) >= 3:
        risk += 15
        factors.append("Multiple failed logins before this session")

    return {"risk_score": _clamp(risk), "risk_factors": factors}


# ─────────────────────── access policy evaluation ───────────────────────────

def evaluate_access_policy(
    user_role: str,
    device_trust_score: int,
    is_mfa_verified: bool,
    client_ip: Optional[str],
    policy: ZeroTrustAccessPolicy,
) -> Dict:
    """Evaluate a single access policy. Returns decision dict."""
    decision = "ALLOW"
    reasons: List[str] = []

    if device_trust_score < policy.min_trust_score:
        decision = "DENY"
        reasons.append(
            f"Device trust score {device_trust_score} < required {policy.min_trust_score}"
        )

    if policy.require_mfa and not is_mfa_verified:
        decision = "DENY"
        reasons.append("MFA required by policy but not verified")

    if policy.allowed_roles and user_role not in policy.allowed_roles:
        decision = "DENY"
        reasons.append(f"Role '{user_role}' not in policy allowed roles")

    if client_ip and policy.blocked_ips and client_ip in policy.blocked_ips:
        decision = "DENY"
        reasons.append(f"Client IP {client_ip} is blocked by policy")

    return {
        "decision":   decision,
        "policy_id":  policy.id,
        "policy_name": policy.name,
        "reasons":    reasons,
        "evaluated_at": utc_now().isoformat(),
    }


# ─────────────────────── session revocation ─────────────────────────────────

async def revoke_session(
    session_id: int,
    revoked_by: str,
    reason: str,
    db: AsyncSession,
) -> bool:
    result = await db.execute(
        select(ZeroTrustSession).where(ZeroTrustSession.id == session_id)
    )
    sess = result.scalar_one_or_none()
    if not sess:
        return False
    sess.is_revoked    = True
    sess.revoked_by    = revoked_by
    sess.revoked_reason = reason
    await db.commit()
    logger.info(f"[ZeroTrust] Session {session_id} revoked by {revoked_by}: {reason}")
    return True
