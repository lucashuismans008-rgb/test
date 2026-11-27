from fastapi import APIRouter, Depends, HTTPException, Body, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone

from app.core.database import get_db
from app.api.deps import get_current_user
from app.models.entities import User, Notification, SeverityLevel

def utc_now():
    return datetime.now(timezone.utc)

router = APIRouter()

@router.get("/")
async def list_notifications(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    res = await db.execute(
        select(Notification)
        .where(Notification.organization_id == current_user.organization_id)
        .order_by(Notification.created_at.desc())
        .limit(25)
    )
    items = res.scalars().all()
    return [
        {
            "id": n.id,
            "title": n.title,
            "message": n.message,
            "severity": n.severity.value,
            "is_read": n.is_read,
            "link": n.link,
            "created_at": n.created_at.isoformat()
        }
        for n in items
    ]

@router.patch("/{notification_id}/read")
async def mark_notification_read(
    notification_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    res = await db.execute(
        select(Notification)
        .where(Notification.id == notification_id)
        .where(Notification.organization_id == current_user.organization_id)
    )
    item = res.scalars().first()
    if not item:
        raise HTTPException(status_code=404, detail="Notification not found")

    item.is_read = True
    await db.commit()
    return {"success": True, "id": item.id}

@router.post("/mark-all-read")
async def mark_all_notifications_read(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    res = await db.execute(
        select(Notification)
        .where(Notification.organization_id == current_user.organization_id)
        .where(Notification.is_read == False)
    )
    items = res.scalars().all()
    for item in items:
        item.is_read = True
    await db.commit()
    return {"success": True, "marked_count": len(items)}
