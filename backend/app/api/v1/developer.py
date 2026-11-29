"""
Developer API Keys & Usage Management
Allows Owners, Admins, and Developers to issue, inspect, and revoke API keys
with fine-grained scopes, rate limits, and audit logs.
"""

from fastapi import APIRouter, Depends, HTTPException, Body, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy import func, desc
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone, timedelta
import secrets
import hashlib

from app.core.database import get_db
from app.api.deps import get_current_user, require_roles
from app.models.entities import User, UserRole, ApiKey, ApiKeyUsageLog, AuditLog

router = APIRouter()

ALLOWED_SCOPES = [
    "read:overview",
    "read:devices",
    "read:incidents",
    "read:events",
    "read:threat_intel",
    "read:reports",
    "write:telemetry"
]

def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


@router.get("/keys")
async def list_api_keys(
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN, UserRole.DEVELOPER])),
    db: AsyncSession = Depends(get_db)
):
    """List all API keys for the current organization."""
    stmt = (
        select(ApiKey)
        .where(ApiKey.organization_id == current_user.organization_id)
        .order_by(ApiKey.created_at.desc())
    )
    res = await db.execute(stmt)
    keys = res.scalars().all()
    
    return [
        {
            "id": k.id,
            "name": k.name,
            "key_prefix": k.key_prefix,
            "scopes": k.scopes or [],
            "rate_limit_per_minute": k.rate_limit_per_minute,
            "is_active": k.is_active,
            "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None,
            "expires_at": k.expires_at.isoformat() if k.expires_at else None,
            "created_at": k.created_at.isoformat() if k.created_at else None,
        }
        for k in keys
    ]


@router.post("/keys")
async def create_api_key(
    payload: Dict[str, Any] = Body(...),
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN, UserRole.DEVELOPER])),
    db: AsyncSession = Depends(get_db)
):
    """
    Generates a new secure live API key.
    Returns the plain-text key once upon creation.
    Stores only the SHA-256 hash.
    """
    name = (payload.get("name") or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="Key name is required.")

    requested_scopes = payload.get("scopes", ["read:overview", "read:devices", "read:incidents"])
    for sc in requested_scopes:
        if sc not in ALLOWED_SCOPES:
            raise HTTPException(status_code=400, detail=f"Invalid scope '{sc}'. Allowed: {ALLOWED_SCOPES}")

    rate_limit = int(payload.get("rate_limit_per_minute", 120))
    if rate_limit < 10 or rate_limit > 1000:
        raise HTTPException(status_code=400, detail="Rate limit must be between 10 and 1000 req/min.")

    # Expiration
    expires_in_days = payload.get("expires_in_days")
    expires_at = utc_now() + timedelta(days=int(expires_in_days)) if expires_in_days else None

    # Generate cryptographically secure API key
    raw_secret = secrets.token_urlsafe(32)
    raw_api_key = f"cg_live_{raw_secret}"
    key_prefix = f"cg_live_{raw_secret[:6]}..."
    key_hash = hashlib.sha256(raw_api_key.encode("utf-8")).hexdigest()

    key_record = ApiKey(
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        name=name,
        key_prefix=key_prefix,
        key_hash=key_hash,
        scopes=requested_scopes,
        rate_limit_per_minute=rate_limit,
        is_active=True,
        expires_at=expires_at,
        created_at=utc_now()
    )
    db.add(key_record)
    
    # Audit log
    audit = AuditLog(
        organization_id=current_user.organization_id,
        user_email=current_user.email,
        action="API_KEY_CREATED",
        resource_type="ApiKey",
        resource_id=name,
        details=f"Created API Key '{name}' with prefix {key_prefix} and scopes {requested_scopes}"
    )
    db.add(audit)
    await db.commit()
    await db.refresh(key_record)

    return {
        "id": key_record.id,
        "name": key_record.name,
        "api_key": raw_api_key,  # Sent ONCE only
        "key_prefix": key_prefix,
        "scopes": key_record.scopes,
        "rate_limit_per_minute": key_record.rate_limit_per_minute,
        "expires_at": key_record.expires_at.isoformat() if key_record.expires_at else None,
        "created_at": key_record.created_at.isoformat() if key_record.created_at else None,
        "message": "Store this key securely. It will never be shown again."
    }


@router.delete("/keys/{key_id}")
async def revoke_api_key(
    key_id: int,
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN])),
    db: AsyncSession = Depends(get_db)
):
    """Revokes an API key. Once revoked, requests will be rejected with 401."""
    stmt = select(ApiKey).where(
        ApiKey.id == key_id,
        ApiKey.organization_id == current_user.organization_id
    )
    res = await db.execute(stmt)
    key_obj = res.scalars().first()
    if not key_obj:
        raise HTTPException(status_code=404, detail="API key not found.")

    key_obj.is_active = False
    
    audit = AuditLog(
        organization_id=current_user.organization_id,
        user_email=current_user.email,
        action="API_KEY_REVOKED",
        resource_type="ApiKey",
        resource_id=str(key_id),
        details=f"Revoked API Key '{key_obj.name}' ({key_obj.key_prefix})"
    )
    db.add(audit)
    await db.commit()

    return {"status": "success", "message": f"API key '{key_obj.name}' revoked successfully."}


@router.get("/usage")
async def get_api_usage_stats(
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN, UserRole.DEVELOPER])),
    db: AsyncSession = Depends(get_db)
):
    """Returns aggregated API usage statistics for external integrations."""
    since_24h = utc_now() - timedelta(hours=24)
    since_7d = utc_now() - timedelta(days=7)

    # Total calls in last 24h
    res_24h = await db.execute(
        select(func.count(ApiKeyUsageLog.id)).where(
            ApiKeyUsageLog.organization_id == current_user.organization_id,
            ApiKeyUsageLog.timestamp >= since_24h
        )
    )
    calls_24h = res_24h.scalar() or 0

    # Total calls in last 7d
    res_7d = await db.execute(
        select(func.count(ApiKeyUsageLog.id)).where(
            ApiKeyUsageLog.organization_id == current_user.organization_id,
            ApiKeyUsageLog.timestamp >= since_7d
        )
    )
    calls_7d = res_7d.scalar() or 0

    # Average latency in ms
    avg_res = await db.execute(
        select(func.avg(ApiKeyUsageLog.response_time_ms)).where(
            ApiKeyUsageLog.organization_id == current_user.organization_id,
            ApiKeyUsageLog.timestamp >= since_24h
        )
    )
    avg_latency = round(avg_res.scalar() or 0.0, 2)

    # Active keys count
    keys_res = await db.execute(
        select(func.count(ApiKey.id)).where(
            ApiKey.organization_id == current_user.organization_id,
            ApiKey.is_active == True
        )
    )
    active_keys_count = keys_res.scalar() or 0

    return {
        "calls_last_24h": calls_24h,
        "calls_last_7d": calls_7d,
        "avg_latency_ms": avg_latency,
        "active_api_keys": active_keys_count,
        "rate_limit_policy": "Tier 1: 120 req/min per key (burst up to 300)"
    }


@router.get("/logs")
async def get_api_usage_logs(
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN, UserRole.DEVELOPER])),
    db: AsyncSession = Depends(get_db)
):
    """Returns recent API usage request logs for audit and debugging."""
    stmt = (
        select(ApiKeyUsageLog)
        .where(ApiKeyUsageLog.organization_id == current_user.organization_id)
        .order_by(ApiKeyUsageLog.timestamp.desc())
        .limit(limit)
    )
    res = await db.execute(stmt)
    logs = res.scalars().all()

    return [
        {
            "id": log.id,
            "api_key_id": log.api_key_id,
            "endpoint": log.endpoint,
            "method": log.method,
            "status_code": log.status_code,
            "ip_address": log.ip_address,
            "response_time_ms": log.response_time_ms,
            "timestamp": log.timestamp.isoformat() if log.timestamp else None,
        }
        for log in logs
    ]
