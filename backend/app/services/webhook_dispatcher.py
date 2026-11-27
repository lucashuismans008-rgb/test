"""
CyberGuard Real-Time Webhook Dispatcher Service
Handles reliable, authenticated outbound event notifications with HMAC-SHA256 signatures,
timestamping, exponential backoff retries, and comprehensive delivery logging.
"""

import hmac
import hashlib
import json
import time
import uuid
import logging
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List
import httpx
from sqlalchemy.future import select

from app.core.database import AsyncSessionLocal
from app.core.security import validate_target_url
from app.models.entities import Webhook, WebhookDeliveryLog

logger = logging.getLogger("CyberGuard.Webhooks")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def compute_signature(secret: str, timestamp_str: str, payload_json: str) -> str:
    """
    Computes standard HMAC-SHA256 signature for webhook payload:
    HMAC(secret, "timestamp.payload_json", sha256)
    """
    message = f"{timestamp_str}.{payload_json}".encode("utf-8")
    signature = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return f"sha256={signature}"


async def dispatch_webhook_event(
    event_type: str,
    organization_id: int,
    payload: Dict[str, Any]
) -> List[Dict[str, Any]]:
    """
    Dispatches an event to all active registered webhooks for the organization.
    Performs retries with backoff and records delivery results.
    """
    results = []
    
    async with AsyncSessionLocal() as db:
        stmt = select(Webhook).where(
            Webhook.organization_id == organization_id,
            Webhook.is_active == True
        )
        res = await db.execute(stmt)
        webhooks: List[Webhook] = res.scalars().all()

        if not webhooks:
            return results

        for webhook in webhooks:
            # Check event subscription filter (empty list means subscribe to all)
            sub_events = webhook.subscribed_events or []
            if sub_events and event_type not in sub_events and "*" not in sub_events:
                continue

            event_id = f"evt_{uuid.uuid4().hex[:16]}"
            timestamp_str = utc_now().isoformat()
            
            event_body = {
                "id": event_id,
                "event": event_type,
                "timestamp": timestamp_str,
                "organization_id": organization_id,
                "data": payload
            }
            body_json = json.dumps(event_body, separators=(",", ":"), default=str)
            signature = compute_signature(webhook.secret, timestamp_str, body_json)

            headers = {
                "Content-Type": "application/json",
                "User-Agent": "CyberGuard-SOC-Webhook/1.0",
                "X-CyberGuard-Event": event_type,
                "X-CyberGuard-Timestamp": timestamp_str,
                "X-CyberGuard-Signature": signature,
                "X-CyberGuard-Delivery": event_id,
            }

            # Revalidate target URL against SSRF and DNS rebinding before dispatch
            valid_dest, ssrf_err, _ = validate_target_url(webhook.target_url, allow_private=False)
            if not valid_dest:
                logger.warning(f"Webhook {webhook.id} target URL {webhook.target_url} blocked by SSRF guard: {ssrf_err}")
                delivery_log = WebhookDeliveryLog(
                    webhook_id=webhook.id,
                    organization_id=organization_id,
                    event_type=event_type,
                    payload=event_body,
                    response_status=400,
                    response_body=f"SSRF Protection blocked destination: {ssrf_err}"[:1000],
                    duration_ms=0.0,
                    is_success=False,
                    attempt=1,
                    created_at=utc_now()
                )
                db.add(delivery_log)
                webhook.failure_count = (webhook.failure_count or 0) + 1
                await db.commit()
                continue

            max_attempts = 3
            last_status = None
            last_body = None
            duration_ms = 0.0
            is_success = False
            attempts_made = 0

            for attempt in range(1, max_attempts + 1):
                attempts_made = attempt
                start_time = time.time()
                try:
                    # Strict TLS certificate verification & redirect-based SSRF defense
                    async with httpx.AsyncClient(timeout=8.0, verify=True, follow_redirects=False) as client:
                        resp = await client.post(
                            webhook.target_url,
                            content=body_json,
                            headers=headers
                        )
                        duration_ms = round((time.time() - start_time) * 1000, 2)
                        last_status = resp.status_code
                        last_body = resp.text[:1000]

                        if 200 <= resp.status_code < 300:
                            is_success = True
                            break
                        else:
                            logger.warning(
                                f"Webhook {webhook.id} ({webhook.target_url}) returned status {resp.status_code} "
                                f"on attempt {attempt}/{max_attempts}"
                            )
                except Exception as ex:
                    duration_ms = round((time.time() - start_time) * 1000, 2)
                    last_status = 0
                    last_body = f"Connection error: {str(ex)}"[:1000]
                    logger.warning(
                        f"Webhook {webhook.id} ({webhook.target_url}) error on attempt {attempt}/{max_attempts}: {ex}"
                    )

                # Exponential backoff between attempts if not last attempt
                if attempt < max_attempts:
                    import asyncio
                    await asyncio.sleep(0.3 * attempt)

            # Record delivery log
            delivery_log = WebhookDeliveryLog(
                webhook_id=webhook.id,
                organization_id=organization_id,
                event_type=event_type,
                payload=event_body,
                response_status=last_status,
                response_body=last_body,
                duration_ms=duration_ms,
                is_success=is_success,
                attempt=attempts_made,
                created_at=utc_now()
            )
            db.add(delivery_log)

            # Update webhook metadata
            webhook.last_triggered_at = utc_now()
            if not is_success:
                webhook.failure_count = (webhook.failure_count or 0) + 1
            else:
                webhook.failure_count = 0

            await db.commit()

            results.append({
                "webhook_id": webhook.id,
                "target_url": webhook.target_url,
                "event": event_type,
                "success": is_success,
                "status_code": last_status,
                "attempts": attempts_made,
                "duration_ms": duration_ms
            })

    return results


async def trigger_webhook(event_type: str, organization_id: int, payload: Dict[str, Any]):
    """
    Fire-and-forget background dispatcher helper.
    """
    import asyncio
    try:
        asyncio.create_task(dispatch_webhook_event(event_type, organization_id, payload))
    except RuntimeError:
        # Fallback if no running loop in current context
        await dispatch_webhook_event(event_type, organization_id, payload)
