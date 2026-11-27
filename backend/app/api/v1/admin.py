from fastapi import APIRouter, Depends, HTTPException, Body, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy import text
from typing import List, Dict, Any
import logging
import secrets

from app.core.database import get_db
from app.core.config import settings
from app.core.security import get_password_hash
from app.api.deps import get_current_user, require_roles
from app.models.entities import User, UserRole, Organization, AuditLog, Endpoint, Scan

logger = logging.getLogger("CyberGuard")

router = APIRouter()

@router.get("/users")
async def list_org_users(
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN])),
    db: AsyncSession = Depends(get_db)
):
    res = await db.execute(
        select(User).where(User.organization_id == current_user.organization_id)
    )
    return [
        {
            "id": u.id,
            "email": u.email,
            "full_name": u.full_name,
            "role": u.role.value,
            "is_active": u.is_active,
            "totp_enabled": u.totp_enabled,
            "created_at": u.created_at.isoformat()
        }
        for u in res.scalars().all()
    ]


@router.post("/users")
async def create_org_user(
    payload: Dict[str, Any] = Body(...),
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN])),
    db: AsyncSession = Depends(get_db)
):
    """
    Creates or invites a user within the caller's organization.
    Enforces strict least privilege: only OWNER can create OWNER or ADMIN roles.
    """
    email = str(payload.get("email", "")).strip().lower()
    full_name = str(payload.get("full_name", "")).strip()
    role_str = str(payload.get("role", "Security Analyst")).strip()
    password = str(payload.get("password", "")).strip() or f"Temp-{secrets.token_urlsafe(12)}!"

    if not email or "@" not in email:
        raise HTTPException(status_code=400, detail="Valid email address is required.")

    # Match UserRole enum
    role_match = next((r for r in UserRole if r.value.lower() == role_str.lower() or r.name.lower() == role_str.lower()), None)
    if not role_match:
        raise HTTPException(status_code=400, detail=f"Invalid role '{role_str}'.")

    # Privilege Escalation Guard: Only an OWNER may create OWNER or ADMIN roles
    if role_match in (UserRole.OWNER, UserRole.ADMIN) and current_user.role != UserRole.OWNER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Privilege Escalation Blocked: Only an Organization Owner can grant Owner or Administrator roles."
        )

    # Check for duplicate user email
    existing = await db.execute(select(User).where(User.email == email))
    if existing.scalars().first():
        raise HTTPException(status_code=400, detail="A user with this email already exists.")

    new_user = User(
        email=email,
        full_name=full_name or email.split("@")[0],
        hashed_password=get_password_hash(password),
        role=role_match,
        organization_id=current_user.organization_id,
        is_active=True,
        must_change_password=True
    )
    db.add(new_user)

    audit = AuditLog(
        organization_id=current_user.organization_id,
        user_email=current_user.email,
        action="USER_CREATED",
        resource_type="User",
        resource_id=email,
        details=f"Created user {email} with role {role_match.value}."
    )
    db.add(audit)
    await db.commit()
    await db.refresh(new_user)

    return {
        "id": new_user.id,
        "email": new_user.email,
        "full_name": new_user.full_name,
        "role": new_user.role.value,
        "must_change_password": new_user.must_change_password
    }


@router.patch("/users/{user_id}/role")
async def update_user_role(
    user_id: int,
    payload: Dict[str, Any] = Body(...),
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN])),
    db: AsyncSession = Depends(get_db)
):
    """
    Updates role for a user within the same organization.
    Prevents self-promotion and unauthorized privilege escalation.
    """
    if user_id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot modify your own administrative role.")

    res = await db.execute(
        select(User).where(User.id == user_id, User.organization_id == current_user.organization_id)
    )
    target_user = res.scalars().first()
    if not target_user:
        raise HTTPException(status_code=404, detail="User not found in this organization.")

    role_str = str(payload.get("role", "")).strip()
    new_role = next((r for r in UserRole if r.value.lower() == role_str.lower() or r.name.lower() == role_str.lower()), None)
    if not new_role:
        raise HTTPException(status_code=400, detail="Invalid role specified.")

    # Privilege Escalation Guard
    if (new_role in (UserRole.OWNER, UserRole.ADMIN) or target_user.role in (UserRole.OWNER, UserRole.ADMIN)) and current_user.role != UserRole.OWNER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Privilege Escalation Blocked: Only an Organization Owner can modify privileged roles."
        )

    target_user.role = new_role
    db.add(AuditLog(
        organization_id=current_user.organization_id,
        user_email=current_user.email,
        action="USER_ROLE_UPDATED",
        resource_type="User",
        resource_id=str(user_id),
        details=f"Updated user {target_user.email} role to {new_role.value}."
    ))
    await db.commit()

    return {"success": True, "user_id": user_id, "new_role": new_role.value}

@router.get("/audit-logs")
async def list_audit_logs(
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN])),
    db: AsyncSession = Depends(get_db)
):
    res = await db.execute(
        select(AuditLog)
        .where(AuditLog.organization_id == current_user.organization_id)
        .order_by(AuditLog.created_at.desc())
        .limit(50)
    )
    return res.scalars().all()

@router.get("/system-health")
async def get_system_health(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    # --- Real database health check ---
    db_status = "Unreachable"
    try:
        await db.execute(text("SELECT 1"))
        db_status = "Connected & Synchronized"
    except Exception as e:
        logger.error(f"DB health check failed: {e}")
        db_status = f"Error: {str(e)[:80]}"

    # --- Real Redis health check ---
    redis_status = "Unreachable"
    try:
        import redis.asyncio as redis_async
        r = redis_async.from_url(settings.REDIS_URL, socket_connect_timeout=1)
        await r.ping()
        await r.aclose()
        redis_status = "Connected"
    except Exception:
        redis_status = "Unreachable (Redis not running — in-process scheduler active)"

    # --- Scanner subsystem check ---
    scanner_status = "Unavailable"
    try:
        from app.services.scanner import WebsiteScannerService  # noqa: F401
        scanner_status = "Ready"
    except ImportError:
        scanner_status = "Module not loaded"

    # --- Endpoint count ---
    ep_res = await db.execute(
        select(Endpoint).where(Endpoint.organization_id == current_user.organization_id)
    )
    endpoint_count = len(ep_res.scalars().all())

    overall = "OPERATIONAL" if db_status.startswith("Connected") else "DEGRADED"

    return {
        "status": overall,
        "api_service": "Healthy (FastAPI async engine)",
        "database": db_status,
        "redis_cache": redis_status,
        "scanner_subsystem": scanner_status,
        "threat_intel_engine": "Active",
        "agent_gateway": f"{endpoint_count} endpoint(s) registered",
        "active_tenancy_mode": "Isolated Multi-Tenant RBAC"
    }


@router.get("/server-monitoring")
async def get_server_infrastructure_monitoring(
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN]))
):
    """
    Returns real, live infrastructure telemetry: CPU, RAM, Disk, PostgreSQL pooling,
    Redis cache status, background worker queue lengths, failure stats, and last backup.
    """
    from app.services.system_metrics import collect_system_metrics
    return await collect_system_metrics()
