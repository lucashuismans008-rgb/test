"""
Webhooks Management Router
Allows management and testing of outbound real-time webhook endpoints.
"""

from fastapi import APIRouter, Depends, HTTPException, Body, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
import secrets
import httpx
import re

from app.core.database import get_db
from app.api.deps import get_current_user, require_roles
from app.core.security import validate_target_url
from app.core.crypto import encrypt_secret, decrypt_secret, mask_secret
from app.models.entities import User, UserRole, Webhook, WebhookDeliveryLog, AuditLog
from app.services.webhook_dispatcher import dispatch_webhook_event

router = APIRouter()

SUPPORTED_EVENTS = [
    "device.registered",
    "device.online",
    "device.offline",
    "incident.created",
    "threat.detected",
    "incident.resolved",
    "agent.revoked",
    "test.ping"
]

def utc_now() -> datetime:
    return datetime.now(timezone.utc)

def is_valid_url(url: str) -> bool:
    regex = re.compile(
        r'^(?:http|https)://'  # http:// or https://
        r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+(?:[A-Z]{2,6}\.?|[A-Z0-9-]{2,}\.?)|'  # domain...
        r'localhost|'  # localhost...
        r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'  # ...or ip
        r'(?::\d+)?'  # optional port
        r'(?:/?|[/?]\S+)$', re.IGNORECASE)
    return re.match(regex, url) is not None


@router.get("/")
async def list_webhooks(
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN, UserRole.DEVELOPER])),
    db: AsyncSession = Depends(get_db)
):
    """List all configured webhooks for current organization."""
    stmt = (
        select(Webhook)
        .where(Webhook.organization_id == current_user.organization_id)
        .order_by(Webhook.created_at.desc())
    )
    res = await db.execute(stmt)
    webhooks = res.scalars().all()

    return [
        {
            "id": w.id,
            "name": w.name,
            "target_url": w.target_url,
            "subscribed_events": w.subscribed_events or [],
            "is_active": w.is_active,
            "failure_count": w.failure_count or 0,
            "last_triggered_at": w.last_triggered_at.isoformat() if w.last_triggered_at else None,
            "created_at": w.created_at.isoformat() if w.created_at else None,
            "secret_preview": mask_secret(decrypt_secret(w.secret)) if w.secret else ""
        }
        for w in webhooks
    ]


@router.post("/")
async def create_webhook(
    payload: Dict[str, Any] = Body(...),
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN])),
    db: AsyncSession = Depends(get_db)
):
    """Create a new webhook destination with auto-generated HMAC secret."""
    name = (payload.get("name") or "").strip()
    target_url = (payload.get("target_url") or "").strip()

    if not name:
        raise HTTPException(status_code=400, detail="Webhook name is required.")
    
    valid, err_msg, _ = validate_target_url(target_url, allow_private=False)
    if not valid:
        raise HTTPException(status_code=400, detail=f"SSRF Protection blocked destination URL: {err_msg}")

    events = payload.get("subscribed_events", SUPPORTED_EVENTS[:-1])
    for ev in events:
        if ev not in SUPPORTED_EVENTS and ev != "*":
            raise HTTPException(status_code=400, detail=f"Unsupported event '{ev}'.")

    # Generate HMAC secret and encrypt at rest
    raw_secret = f"whsec_{secrets.token_hex(24)}"
    encrypted_secret = encrypt_secret(raw_secret)

    webhook = Webhook(
        organization_id=current_user.organization_id,
        name=name,
        target_url=target_url,
        secret=encrypted_secret,
        subscribed_events=events,
        is_active=True,
        failure_count=0,
        created_at=utc_now()
    )
    db.add(webhook)

    audit = AuditLog(
        organization_id=current_user.organization_id,
        user_email=current_user.email,
        action="WEBHOOK_CREATED",
        resource_type="Webhook",
        resource_id=name,
        details=f"Created Webhook '{name}' pointing to {target_url} for events: {events}"
    )
    db.add(audit)
    await db.commit()
    await db.refresh(webhook)

    return {
        "id": webhook.id,
        "name": webhook.name,
        "target_url": webhook.target_url,
        "secret": raw_secret,  # Returned in plain text exactly once — not stored in plaintext
        "subscribed_events": webhook.subscribed_events,
        "is_active": webhook.is_active,
        "created_at": webhook.created_at.isoformat(),
        "message": "Store the HMAC signing secret safely to verify signature headers."
    }


@router.patch("/{webhook_id}")
async def update_webhook(
    webhook_id: int,
    payload: Dict[str, Any] = Body(...),
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN])),
    db: AsyncSession = Depends(get_db)
):
    """Update webhook properties (target URL, events, active status)."""
    stmt = select(Webhook).where(
        Webhook.id == webhook_id,
        Webhook.organization_id == current_user.organization_id
    )
    res = await db.execute(stmt)
    webhook = res.scalars().first()
    if not webhook:
        raise HTTPException(status_code=404, detail="Webhook not found.")

    if "name" in payload and payload["name"].strip():
        webhook.name = payload["name"].strip()
    if "target_url" in payload:
        url = payload["target_url"].strip()
        valid, err_msg, _ = validate_target_url(url, allow_private=False)
        if not valid:
            raise HTTPException(status_code=400, detail=f"SSRF Protection blocked destination URL: {err_msg}")
        webhook.target_url = url
    if "subscribed_events" in payload:
        webhook.subscribed_events = payload["subscribed_events"]
    if "is_active" in payload:
        webhook.is_active = bool(payload["is_active"])

    await db.commit()
    await db.refresh(webhook)

    return {
        "id": webhook.id,
        "name": webhook.name,
        "target_url": webhook.target_url,
        "subscribed_events": webhook.subscribed_events,
        "is_active": webhook.is_active,
        "status": "updated"
    }


@router.delete("/{webhook_id}")
async def delete_webhook(
    webhook_id: int,
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN])),
    db: AsyncSession = Depends(get_db)
):
    """Delete a webhook and all its delivery logs."""
    stmt = select(Webhook).where(
        Webhook.id == webhook_id,
        Webhook.organization_id == current_user.organization_id
    )
    res = await db.execute(stmt)
    webhook = res.scalars().first()
    if not webhook:
        raise HTTPException(status_code=404, detail="Webhook not found.")

    await db.delete(webhook)
    await db.commit()
    return {"status": "success", "message": f"Webhook '{webhook.name}' deleted."}


@router.post("/{webhook_id}/test")
async def test_webhook_delivery(
    webhook_id: int,
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN, UserRole.DEVELOPER])),
    db: AsyncSession = Depends(get_db)
):
    """
    Triggers an immediate test ping event (`test.ping`) to the webhook destination
    and returns full delivery diagnostic telemetry.
    """
    stmt = select(Webhook).where(
        Webhook.id == webhook_id,
        Webhook.organization_id == current_user.organization_id
    )
    res = await db.execute(stmt)
    webhook = res.scalars().first()
    if not webhook:
        raise HTTPException(status_code=404, detail="Webhook not found.")

    ping_payload = {
        "test": True,
        "message": "CyberGuard SOC Webhook Verification Ping",
        "sender": current_user.email,
        "organization_id": current_user.organization_id,
        "timestamp": utc_now().isoformat()
    }

    results = await dispatch_webhook_event(
        event_type="test.ping",
        organization_id=current_user.organization_id,
        payload=ping_payload
    )

    this_result = next((r for r in results if r["webhook_id"] == webhook_id), None)
    return {
        "status": "success" if this_result and this_result.get("success") else "failed",
        "result": this_result or {"error": "Target could not be reached or timed out"}
    }


@router.get("/{webhook_id}/deliveries")
async def get_webhook_deliveries(
    webhook_id: int,
    limit: int = Query(30, ge=1, le=100),
    current_user: User = Depends(require_roles([UserRole.OWNER, UserRole.ADMIN, UserRole.DEVELOPER])),
    db: AsyncSession = Depends(get_db)
):
    """Returns delivery audit logs for a specific webhook."""
    stmt = (
        select(WebhookDeliveryLog)
        .where(
            WebhookDeliveryLog.webhook_id == webhook_id,
            WebhookDeliveryLog.organization_id == current_user.organization_id
        )
        .order_by(WebhookDeliveryLog.created_at.desc())
        .limit(limit)
    )
    res = await db.execute(stmt)
    logs = res.scalars().all()

    return [
        {
            "id": l.id,
            "event_type": l.event_type,
            "is_success": l.is_success,
            "response_status": l.response_status,
            "response_body": l.response_body,
            "duration_ms": l.duration_ms,
            "attempt": l.attempt,
            "payload": l.payload,
            "created_at": l.created_at.isoformat() if l.created_at else None
        }
        for l in logs
    ]
