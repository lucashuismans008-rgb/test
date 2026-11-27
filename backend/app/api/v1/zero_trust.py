"""
Zero Trust Security API – Phase 6
Device trust scores, session risk tracking, and access policy management.
"""
from __future__ import annotations

import hashlib
import secrets
import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.api.deps import get_current_user, require_roles
from app.models.entities import (
    ZeroTrustDevice, ZeroTrustSession, ZeroTrustAccessPolicy,
    ZeroTrustTrustLevel, User, UserRole
)
from app.services.zero_trust import (
    calculate_device_trust_score, _trust_level_from_score,
    calculate_session_risk, evaluate_access_policy, revoke_session
)

logger = logging.getLogger("CyberGuard.API.ZeroTrust")
router = APIRouter()


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _require_admin(current_user: User = Depends(get_current_user)):
    if current_user.role not in [UserRole.OWNER, UserRole.ADMIN]:
        raise HTTPException(status_code=403, detail="Admin role required")
    return current_user


def _device_to_dict(d: ZeroTrustDevice) -> Dict:
    return {
        "id":                 d.id,
        "device_fingerprint": d.device_fingerprint,
        "hostname":           d.hostname,
        "ip_address":         d.ip_address,
        "mac_address":        d.mac_address,
        "os_name":            d.os_name,
        "trust_score":        d.trust_score,
        "trust_level":        d.trust_level.value if hasattr(d.trust_level, "value") else d.trust_level,
        "is_compliant":       d.is_compliant,
        "compliance_checks":  d.compliance_checks,
        "last_verified":      d.last_verified.isoformat() if d.last_verified else None,
        "registered_at":      d.registered_at.isoformat() if d.registered_at else None,
    }


def _session_to_dict(s: ZeroTrustSession) -> Dict:
    return {
        "id":                 s.id,
        "user_email":         s.user_email,
        "device_fingerprint": s.device_fingerprint,
        "ip_address":         s.ip_address,
        "risk_score":         s.risk_score,
        "risk_factors":       s.risk_factors,
        "mfa_verified":       s.mfa_verified,
        "is_revoked":         s.is_revoked,
        "revoked_by":         s.revoked_by,
        "revoked_reason":     s.revoked_reason,
        "created_at":         s.created_at.isoformat() if s.created_at else None,
        "last_active":        s.last_active.isoformat() if s.last_active else None,
        "expires_at":         s.expires_at.isoformat() if s.expires_at else None,
    }


def _policy_to_dict(p: ZeroTrustAccessPolicy) -> Dict:
    return {
        "id":              p.id,
        "name":            p.name,
        "description":     p.description,
        "min_trust_score": p.min_trust_score,
        "require_mfa":     p.require_mfa,
        "allowed_roles":   p.allowed_roles,
        "blocked_ips":     p.blocked_ips,
        "is_active":       p.is_active,
        "created_by":      p.created_by,
        "created_at":      p.created_at.isoformat() if p.created_at else None,
    }


# ─────────────────────── Devices ─────────────────────────────────────────

class DeviceRegistrationRequest(BaseModel):
    device_fingerprint: str
    hostname: Optional[str] = None
    ip_address: Optional[str] = None
    mac_address: Optional[str] = None
    os_name: Optional[str] = None
    compliance_checks: Optional[Dict[str, Any]] = None


@router.get("/devices", summary="List registered Zero Trust devices")
async def list_devices(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(ZeroTrustDevice).where(
            ZeroTrustDevice.organization_id == current_user.organization_id
        ).order_by(ZeroTrustDevice.trust_score.desc())
    )
    return [_device_to_dict(d) for d in result.scalars().all()]


@router.post("/devices/register", summary="Register or update a device")
async def register_device(
    payload: DeviceRegistrationRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    org_id = current_user.organization_id

    # Check if device already registered
    result = await db.execute(
        select(ZeroTrustDevice).where(
            ZeroTrustDevice.organization_id == org_id,
            ZeroTrustDevice.device_fingerprint == payload.device_fingerprint,
        )
    )
    device = result.scalar_one_or_none()

    compliance = payload.compliance_checks or {}
    trust_score = calculate_device_trust_score({"compliance_checks": compliance})
    trust_level = _trust_level_from_score(trust_score)

    if device:
        device.hostname          = payload.hostname or device.hostname
        device.ip_address        = payload.ip_address or device.ip_address
        device.mac_address       = payload.mac_address or device.mac_address
        device.os_name           = payload.os_name or device.os_name
        device.compliance_checks = compliance
        device.trust_score       = trust_score
        device.trust_level       = trust_level
        device.is_compliant      = trust_score >= 60
        device.last_verified     = utc_now()
    else:
        device = ZeroTrustDevice(
            organization_id    = org_id,
            device_fingerprint = payload.device_fingerprint,
            hostname           = payload.hostname,
            ip_address         = payload.ip_address,
            mac_address        = payload.mac_address,
            os_name            = payload.os_name,
            compliance_checks  = compliance,
            trust_score        = trust_score,
            trust_level        = trust_level,
            is_compliant       = trust_score >= 60,
        )
        db.add(device)

    await db.commit()
    await db.refresh(device)
    return _device_to_dict(device)


# ─────────────────────── Sessions ────────────────────────────────────────

class SessionCreateRequest(BaseModel):
    user_email: str
    device_fingerprint: Optional[str] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    mfa_verified: Optional[bool] = False
    new_ip: Optional[bool] = False
    failed_logins_before: Optional[int] = 0


@router.get("/sessions", summary="List active sessions with risk scores")
async def list_sessions(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(ZeroTrustSession).where(
            ZeroTrustSession.organization_id == current_user.organization_id,
            ZeroTrustSession.is_revoked == False,
        ).order_by(ZeroTrustSession.risk_score.desc())
    )
    return [_session_to_dict(s) for s in result.scalars().all()]


@router.post("/sessions", summary="Create a tracked session")
async def create_session(
    payload: SessionCreateRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    org_id = current_user.organization_id

    # Look up device trust
    device_trust = 50  # default
    if payload.device_fingerprint:
        dr = await db.execute(
            select(ZeroTrustDevice).where(
                ZeroTrustDevice.organization_id == org_id,
                ZeroTrustDevice.device_fingerprint == payload.device_fingerprint,
            )
        )
        dev = dr.scalar_one_or_none()
        if dev:
            device_trust = dev.trust_score

    risk_data = calculate_session_risk(
        {
            "new_ip":                payload.new_ip,
            "failed_logins_before":  payload.failed_logins_before,
        },
        device_trust,
        payload.mfa_verified or False,
    )

    token_hash = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
    session = ZeroTrustSession(
        organization_id    = org_id,
        user_id            = current_user.id,
        user_email         = payload.user_email,
        device_fingerprint = payload.device_fingerprint,
        session_token_hash = token_hash,
        ip_address         = payload.ip_address,
        user_agent         = payload.user_agent,
        risk_score         = risk_data["risk_score"],
        risk_factors       = risk_data["risk_factors"],
        mfa_verified       = payload.mfa_verified or False,
        expires_at         = utc_now() + timedelta(hours=8),
    )
    db.add(session)
    await db.commit()
    await db.refresh(session)
    return _session_to_dict(session)


@router.post("/sessions/{session_id}/revoke", summary="Revoke a session (admin only)")
async def revoke_zt_session(
    session_id: int,
    reason: str = "Administrative revocation",
    admin: User = Depends(_require_admin),
    db: AsyncSession = Depends(get_db),
):
    # Ensure session belongs to org
    result = await db.execute(
        select(ZeroTrustSession).where(
            ZeroTrustSession.id == session_id,
            ZeroTrustSession.organization_id == admin.organization_id,
        )
    )
    sess = result.scalar_one_or_none()
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")

    success = await revoke_session(session_id, admin.email, reason, db)
    if not success:
        raise HTTPException(status_code=500, detail="Failed to revoke session")
    return {"revoked": True, "session_id": session_id, "revoked_by": admin.email}


# ─────────────────────── Access Policies ─────────────────────────────────

class PolicyCreateRequest(BaseModel):
    name: str
    description: Optional[str] = None
    min_trust_score: int = 60
    require_mfa: bool = True
    allowed_roles: Optional[List[str]] = None
    blocked_ips: Optional[List[str]] = None


@router.get("/policies", summary="List access policies")
async def list_policies(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(ZeroTrustAccessPolicy).where(
            ZeroTrustAccessPolicy.organization_id == current_user.organization_id
        )
    )
    return [_policy_to_dict(p) for p in result.scalars().all()]


@router.post("/policies", summary="Create access policy (admin only)")
async def create_policy(
    payload: PolicyCreateRequest,
    admin: User = Depends(_require_admin),
    db: AsyncSession = Depends(get_db),
):
    policy = ZeroTrustAccessPolicy(
        organization_id = admin.organization_id,
        name            = payload.name,
        description     = payload.description,
        min_trust_score = payload.min_trust_score,
        require_mfa     = payload.require_mfa,
        allowed_roles   = payload.allowed_roles or [],
        blocked_ips     = payload.blocked_ips or [],
        is_active       = True,
        created_by      = admin.email,
    )
    db.add(policy)
    await db.commit()
    await db.refresh(policy)
    return _policy_to_dict(policy)


@router.put("/policies/{policy_id}", summary="Update access policy (admin only)")
async def update_policy(
    policy_id: int,
    payload: PolicyCreateRequest,
    admin: User = Depends(_require_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(ZeroTrustAccessPolicy).where(
            ZeroTrustAccessPolicy.id == policy_id,
            ZeroTrustAccessPolicy.organization_id == admin.organization_id,
        )
    )
    policy = result.scalar_one_or_none()
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")

    policy.name            = payload.name
    policy.description     = payload.description
    policy.min_trust_score = payload.min_trust_score
    policy.require_mfa     = payload.require_mfa
    policy.allowed_roles   = payload.allowed_roles or []
    policy.blocked_ips     = payload.blocked_ips or []
    await db.commit()
    await db.refresh(policy)
    return _policy_to_dict(policy)


# ─────────────────────── Access Evaluation ───────────────────────────────

class AccessEvalRequest(BaseModel):
    device_fingerprint: Optional[str] = None
    is_mfa_verified: bool = False
    client_ip: Optional[str] = None
    user_role: Optional[str] = None


@router.post("/evaluate", summary="Evaluate a live access request against policies")
async def evaluate_access(
    payload: AccessEvalRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    org_id = current_user.organization_id

    # Get device trust score
    device_trust = 50
    if payload.device_fingerprint:
        dr = await db.execute(
            select(ZeroTrustDevice).where(
                ZeroTrustDevice.organization_id == org_id,
                ZeroTrustDevice.device_fingerprint == payload.device_fingerprint,
            )
        )
        dev = dr.scalar_one_or_none()
        if dev:
            device_trust = dev.trust_score

    # Get active policies
    pr = await db.execute(
        select(ZeroTrustAccessPolicy).where(
            ZeroTrustAccessPolicy.organization_id == org_id,
            ZeroTrustAccessPolicy.is_active == True,
        )
    )
    policies = pr.scalars().all()

    decisions = []
    final_decision = "ALLOW"
    for policy in policies:
        d = evaluate_access_policy(
            user_role         = payload.user_role or current_user.role.value,
            device_trust_score = device_trust,
            is_mfa_verified   = payload.is_mfa_verified,
            client_ip         = payload.client_ip,
            policy            = policy,
        )
        decisions.append(d)
        if d["decision"] == "DENY":
            final_decision = "DENY"

    return {
        "final_decision":  final_decision,
        "device_trust":    device_trust,
        "policy_decisions": decisions,
        "evaluated_at":    utc_now().isoformat(),
    }
