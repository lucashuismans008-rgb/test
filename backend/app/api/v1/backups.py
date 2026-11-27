"""
Backup & Recovery API Router
Provides authenticated management of disaster recovery snapshots, integrity audits, and restores.
"""
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import List, Dict, Any

from app.core.database import get_db
from app.api.deps import get_current_user, require_roles
from app.models.entities import User, UserRole, BackupRecord, AuditLog
from app.services.backup import create_backup, verify_backup_integrity, restore_backup

router = APIRouter()


@router.get("/")
async def list_backups(
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN])),
    db: AsyncSession = Depends(get_db)
):
    """Lists all stored backup archives and their verification status."""
    res = await db.execute(select(BackupRecord).order_by(BackupRecord.created_at.desc()).limit(100))
    records = res.scalars().all()
    return [
        {
            "id": r.id,
            "filename": r.filename,
            "size_bytes": r.size_bytes,
            "sha256_hash": r.sha256_hash,
            "backup_type": r.backup_type,
            "status": r.status,
            "is_verified": r.is_verified,
            "verified_at": r.verified_at.isoformat() if r.verified_at else None,
            "created_by": r.created_by,
            "created_at": r.created_at.isoformat(),
            "details": r.details,
        }
        for r in records
    ]


@router.post("/create")
async def trigger_manual_backup(
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN])),
    db: AsyncSession = Depends(get_db)
):
    """Triggers an immediate database backup and verifies integrity."""
    rec = await create_backup(
        backup_type="MANUAL",
        created_by=current_user.email,
        organization_id=current_user.organization_id
    )
    db.add(AuditLog(
        organization_id=current_user.organization_id,
        user_email=current_user.email,
        action="DATABASE_BACKUP_CREATED",
        resource_type="BackupRecord",
        resource_id=str(rec.id),
        details=f"Manual backup '{rec.filename}' created ({rec.size_bytes} bytes)."
    ))
    await db.commit()

    return {
        "success": True,
        "backup_id": rec.id,
        "filename": rec.filename,
        "size_bytes": rec.size_bytes,
        "sha256_hash": rec.sha256_hash,
        "status": rec.status,
    }


@router.post("/{backup_id}/verify")
async def audit_backup_integrity(
    backup_id: int,
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN]))
):
    """Audits SHA256 integrity and file readability of a specific backup archive."""
    result = await verify_backup_integrity(backup_id)
    if not result.get("valid"):
        raise HTTPException(status_code=400, detail=result.get("message", "Integrity check failed."))
    return result


@router.post("/{backup_id}/restore")
async def execute_restore(
    backup_id: int,
    current_user: User = Depends(require_roles([UserRole.OWNER]))  # Only Owner can restore database
):
    """Restores database from an existing verified backup archive (Owner only)."""
    result = await restore_backup(backup_id, restored_by=current_user.email)
    if not result.get("success"):
        raise HTTPException(status_code=500, detail=result.get("message", "Restoration failed."))
    return result
