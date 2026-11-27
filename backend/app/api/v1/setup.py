"""
Installation & Setup Wizard API Router
Provides first-run configuration of production database parameters, Redis connectivity,
domain/TLS settings, organization registration, and initial root administrator account.
Never exposes stored secrets or passwords in responses.
"""
from fastapi import APIRouter, Depends, HTTPException, Body, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import Dict, Any, Optional
import secrets
import re

from app.core.database import get_db, AsyncSessionLocal
from app.core.config import settings
from app.core.security import get_password_hash
from app.core.validate_config import validate_production_configuration
from app.models.entities import User, UserRole, Organization, SystemSetting, AuditLog

router = APIRouter()


@router.get("/status")
async def get_installation_status(db: AsyncSession = Depends(get_db)):
    """
    Checks if CyberGuard is already initialized and configured.
    Returns installation status and config audit results.
    """
    res = await db.execute(select(User).where(User.role == UserRole.OWNER))
    has_owner = bool(res.scalars().first())

    # Check setup_completed setting
    setting_res = await db.execute(
        select(SystemSetting).where(SystemSetting.key == "setup_completed")
    )
    is_setup_done = bool(setting_res.scalars().first()) or (has_owner and settings.SETUP_COMPLETE)

    config_audit = validate_production_configuration()

    return {
        "is_initialized": is_setup_done,
        "has_owner": has_owner,
        "environment": settings.ENVIRONMENT,
        "config_audit": config_audit,
    }


@router.post("/configure")
async def perform_initial_configuration(
    payload: Dict[str, Any] = Body(...),
    db: AsyncSession = Depends(get_db)
):
    """
    Executes initial system configuration. Can only be executed once.
    Configures organization name, administrator credentials, and system settings.
    """
    # Check if already initialized
    user_check = await db.execute(select(User).where(User.role == UserRole.OWNER))
    existing_owner = user_check.scalars().first()
    if existing_owner and settings.SETUP_COMPLETE:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="System is already initialized. Modify settings via authenticated administration."
        )

    admin_email = str(payload.get("admin_email", "")).strip().lower()
    admin_password = str(payload.get("admin_password", "")).strip()
    full_name = str(payload.get("full_name", "Lead SOC Architect")).strip()
    org_name = str(payload.get("organization_name", "CyberGuard SOC Enterprise")).strip()

    if not admin_email or "@" not in admin_email:
        raise HTTPException(status_code=400, detail="A valid administrator email is required.")

    # Enforce strong password policy for initial admin
    if len(admin_password) < 10 or not re.search(r"[A-Z]", admin_password) or not re.search(r"[0-9]", admin_password):
        raise HTTPException(
            status_code=400,
            detail="Password must be at least 10 characters long and include an uppercase letter and a number."
        )

    # 1. Create or update Organization
    org_res = await db.execute(select(Organization).where(Organization.name == org_name))
    org = org_res.scalars().first()
    if not org:
        org = Organization(
            name=org_name,
            agent_registration_token=f"cg-token-{secrets.token_hex(16)}",
            settings_config={
                "domain": str(payload.get("domain", "localhost")),
                "enable_https": bool(payload.get("enable_https", True)),
                "alert_email": admin_email,
                "strict_ssrf": True,
            }
        )
        db.add(org)
        await db.flush()

    # 2. Create Owner Account
    user = User(
        email=admin_email,
        hashed_password=get_password_hash(admin_password),
        full_name=full_name,
        role=UserRole.OWNER,
        organization_id=org.id,
        is_active=True,
        must_change_password=False,
    )
    db.add(user)

    # 3. Save setup_completed setting
    db.add(SystemSetting(key="setup_completed", value="true"))
    db.add(SystemSetting(key="configured_domain", value=str(payload.get("domain", "localhost"))))

    # 4. Audit Log
    db.add(AuditLog(
        organization_id=org.id,
        user_email=admin_email,
        action="SYSTEM_INITIALIZED",
        resource_type="System",
        resource_id="1",
        details=f"System initialized with organization '{org_name}' and owner '{admin_email}'."
    ))

    await db.commit()

    return {
        "success": True,
        "message": "CyberGuard Enterprise successfully initialized.",
        "organization_name": org.name,
        "admin_email": admin_email,
        "token_prefix": org.agent_registration_token[:8] + "...",  # Masked
        "is_initialized": True,
    }
