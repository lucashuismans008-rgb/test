from fastapi import APIRouter, Depends, HTTPException, Body, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import Dict, Any, Optional
import secrets

from app.core.database import get_db
from app.api.deps import get_current_user, require_roles
from app.models.entities import User, UserRole, Organization, AuditLog

router = APIRouter()

@router.get("/")
async def get_settings(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    org_res = await db.execute(select(Organization).where(Organization.id == current_user.organization_id))
    org = org_res.scalars().first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    cfg = org.settings_config or {}
    return {
        "organization_name": org.name,
        "agent_registration_token": org.agent_registration_token,
        "strict_ssrf": cfg.get("strict_ssrf", True),
        "enforce_mfa": cfg.get("enforce_mfa", False),
        "alert_email": cfg.get("alert_email", current_user.email),
        "user_totp_enabled": current_user.totp_enabled
    }

@router.patch("/")
async def update_settings(
    payload: Dict[str, Any] = Body(...),
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN])),
    db: AsyncSession = Depends(get_db)
):
    org_res = await db.execute(select(Organization).where(Organization.id == current_user.organization_id))
    org = org_res.scalars().first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    cfg = dict(org.settings_config or {})
    if "strict_ssrf" in payload:
        cfg["strict_ssrf"] = bool(payload["strict_ssrf"])
    if "enforce_mfa" in payload:
        cfg["enforce_mfa"] = bool(payload["enforce_mfa"])
    if "alert_email" in payload:
        cfg["alert_email"] = str(payload["alert_email"]).strip()

    org.settings_config = cfg

    # Option to regenerate or explicitly restore registration token
    if "agent_registration_token" in payload and payload["agent_registration_token"]:
        org.agent_registration_token = str(payload["agent_registration_token"]).strip()
    elif payload.get("regenerate_token"):
        org.agent_registration_token = f"cg-token-{secrets.token_hex(16)}"

    audit = AuditLog(
        organization_id=org.id,
        user_email=current_user.email,
        action="ORGANIZATION_SETTINGS_UPDATED",
        resource_type="Organization",
        resource_id=str(org.id),
        details="Platform settings updated by admin."
    )
    db.add(audit)
    await db.commit()

    return {
        "success": True,
        "organization_name": org.name,
        "agent_registration_token": org.agent_registration_token,
        "strict_ssrf": cfg.get("strict_ssrf", True),
        "enforce_mfa": cfg.get("enforce_mfa", False),
        "alert_email": cfg.get("alert_email", current_user.email)
    }
