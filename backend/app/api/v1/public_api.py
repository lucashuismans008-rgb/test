"""
Public External Developer API Router
Enables external platforms, integrations, and third-party tools to interact
with CyberGuard via secure, rate-limited, scoped API Keys.
"""

from fastapi import APIRouter, Depends, HTTPException, Header, Request, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy import func, desc
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone, timedelta
import hashlib
import time

from app.core.database import get_db, AsyncSessionLocal
from app.models.entities import (
    ApiKey, ApiKeyUsageLog, Endpoint, EndpointStatus, Incident, IncidentStatus,
    EndpointAlert, ThreatIndicator, Vulnerability, Organization
)

router = APIRouter()

def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ApiKeyContext:
    def __init__(self, key: ApiKey, org_id: int):
        self.key = key
        self.organization_id = org_id
        self.scopes = key.scopes or []


async def verify_public_api_key(
    request: Request,
    authorization: Optional[str] = Header(None),
    x_api_key: Optional[str] = Header(None),
    db: AsyncSession = Depends(get_db)
) -> ApiKeyContext:
    """
    Authenticates external API requests using Bearer token or X-API-Key header.
    Validates cryptographic SHA-256 hash, active status, expiration, and enforces rate limiting.
    """
    token = None
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    elif x_api_key:
        token = x_api_key.strip()

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing API Key. Supply via 'Authorization: Bearer <key>' or 'X-API-Key: <key>' header.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    # Hash the submitted key
    key_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()

    # Query key
    res = await db.execute(select(ApiKey).where(ApiKey.key_hash == key_hash))
    key_obj = res.scalars().first()

    if not key_obj or not key_obj.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or revoked API Key."
        )

    # Check expiration
    if key_obj.expires_at:
        aware_exp = key_obj.expires_at.replace(tzinfo=timezone.utc) if key_obj.expires_at.tzinfo is None else key_obj.expires_at
        if aware_exp < utc_now():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="API Key has expired."
            )

    # Rate limiting check (sliding 60 seconds window)
    window_start = utc_now() - timedelta(seconds=60)
    count_res = await db.execute(
        select(func.count(ApiKeyUsageLog.id)).where(
            ApiKeyUsageLog.api_key_id == key_obj.id,
            ApiKeyUsageLog.timestamp >= window_start
        )
    )
    calls_in_window = count_res.scalar() or 0
    limit = key_obj.rate_limit_per_minute or 120

    if calls_in_window >= limit:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded: {limit} requests per minute.",
            headers={"Retry-After": "60"}
        )

    # Update last used
    key_obj.last_used_at = utc_now()
    await db.commit()

    # Attach context to request state for audit middleware/dependency logging
    request.state.api_key_id = key_obj.id
    request.state.organization_id = key_obj.organization_id
    request.state.start_time = time.time()

    return ApiKeyContext(key=key_obj, org_id=key_obj.organization_id)


def require_scope(required_scope: str):
    """Factory dependency to enforce specific scope permissions."""
    async def scope_checker(ctx: ApiKeyContext = Depends(verify_public_api_key)):
        if required_scope not in ctx.scopes and "*" not in ctx.scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: API Key lacks required scope '{required_scope}'."
            )
        return ctx
    return scope_checker


async def log_api_call(request: Request, status_code: int = 200):
    """Helper to log API request execution into ApiKeyUsageLog."""
    api_key_id = getattr(request.state, "api_key_id", None)
    org_id = getattr(request.state, "organization_id", None)
    start_time = getattr(request.state, "start_time", None)

    if api_key_id and org_id and start_time:
        duration_ms = round((time.time() - start_time) * 1000, 2)
        client_ip = request.client.host if request.client else "unknown"
        
        async with AsyncSessionLocal() as session:
            log = ApiKeyUsageLog(
                api_key_id=api_key_id,
                organization_id=org_id,
                endpoint=request.url.path,
                method=request.method,
                status_code=status_code,
                ip_address=client_ip,
                response_time_ms=duration_ms,
                timestamp=utc_now()
            )
            session.add(log)
            await session.commit()


# --- Public API Endpoints ---

@router.get("/overview")
async def get_public_overview(
    request: Request,
    ctx: ApiKeyContext = Depends(require_scope("read:overview")),
    db: AsyncSession = Depends(get_db)
):
    """Returns high-level SOC security overview, endpoint counts, and incident status."""
    try:
        # Endpoints
        ep_res = await db.execute(select(Endpoint).where(Endpoint.organization_id == ctx.organization_id))
        endpoints = ep_res.scalars().all()
        total_endpoints = len(endpoints)
        online_endpoints = sum(1 for e in endpoints if e.status == EndpointStatus.ONLINE and not e.is_revoked)

        # Incidents
        inc_res = await db.execute(
            select(Incident).where(
                Incident.organization_id == ctx.organization_id,
                Incident.status.in_([IncidentStatus.OPEN, IncidentStatus.INVESTIGATING])
            )
        )
        active_incidents = len(inc_res.scalars().all())

        # Alerts
        alert_res = await db.execute(
            select(EndpointAlert).where(
                EndpointAlert.organization_id == ctx.organization_id,
                EndpointAlert.status.in_(["New", "Investigating"])
            )
        )
        active_alerts = len(alert_res.scalars().all())

        response_data = {
            "platform": "CyberGuard Enterprise SOC",
            "organization_id": ctx.organization_id,
            "timestamp": utc_now().isoformat(),
            "metrics": {
                "total_endpoints": total_endpoints,
                "online_endpoints": online_endpoints,
                "offline_endpoints": total_endpoints - online_endpoints,
                "active_incidents": active_incidents,
                "active_alerts": active_alerts,
                "security_status": "MONITORED" if total_endpoints > 0 else "NO_ENDPOINTS"
            }
        }
        await log_api_call(request, 200)
        return response_data
    except Exception as ex:
        await log_api_call(request, 500)
        raise HTTPException(status_code=500, detail=str(ex))


@router.get("/device-status")
async def get_public_device_status(
    request: Request,
    ctx: ApiKeyContext = Depends(require_scope("read:devices")),
    db: AsyncSession = Depends(get_db)
):
    """Returns list of registered endpoints, online health, and security agent telemetry."""
    try:
        res = await db.execute(
            select(Endpoint)
            .where(Endpoint.organization_id == ctx.organization_id)
            .order_by(Endpoint.last_seen.desc())
        )
        endpoints = res.scalars().all()

        device_list = [
            {
                "id": ep.id,
                "device_id": ep.device_id,
                "hostname": ep.hostname,
                "status": ep.status.value if hasattr(ep.status, "value") else str(ep.status),
                "is_isolated": bool(ep.isolation_status),
                "os_name": ep.os_name,
                "os_version": ep.os_version,
                "ip_address": ep.ip_address,
                "mac_address": ep.mac_address,
                "defender_status": ep.defender_status,
                "firewall_status": ep.firewall_status,
                "process_count": ep.process_count,
                "agent_version": ep.agent_version,
                "last_seen": ep.last_seen.isoformat() if ep.last_seen else None,
                "risk_score": ep.risk_score or 0.0
            }
            for ep in endpoints
        ]

        data = {
            "organization_id": ctx.organization_id,
            "count": len(device_list),
            "devices": device_list
        }
        await log_api_call(request, 200)
        return data
    except Exception as ex:
        await log_api_call(request, 500)
        raise HTTPException(status_code=500, detail=str(ex))


@router.get("/incidents")
async def get_public_incidents(
    request: Request,
    status_filter: Optional[str] = Query(None, alias="status"),
    limit: int = Query(50, ge=1, le=100),
    ctx: ApiKeyContext = Depends(require_scope("read:incidents")),
    db: AsyncSession = Depends(get_db)
):
    """Returns list of security incidents with status, severity, and forensic details."""
    try:
        stmt = select(Incident).where(Incident.organization_id == ctx.organization_id)
        if status_filter:
            stmt = stmt.where(Incident.status == status_filter)

        stmt = stmt.order_by(Incident.created_at.desc()).limit(limit)
        res = await db.execute(stmt)
        incidents = res.scalars().all()

        inc_list = [
            {
                "id": inc.id,
                "incident_code": inc.incident_code,
                "title": inc.title,
                "description": inc.description,
                "severity": inc.severity.value if hasattr(inc.severity, "value") else str(inc.severity),
                "status": inc.status.value if hasattr(inc.status, "value") else str(inc.status),
                "detection_source": inc.detection_source,
                "affected_assets": inc.affected_assets,
                "assigned_to": inc.assigned_to,
                "created_at": inc.created_at.isoformat() if inc.created_at else None,
                "updated_at": inc.updated_at.isoformat() if inc.updated_at else None,
            }
            for inc in incidents
        ]

        data = {
            "organization_id": ctx.organization_id,
            "count": len(inc_list),
            "incidents": inc_list
        }
        await log_api_call(request, 200)
        return data
    except Exception as ex:
        await log_api_call(request, 500)
        raise HTTPException(status_code=500, detail=str(ex))


@router.get("/events")
async def get_public_events(
    request: Request,
    limit: int = Query(50, ge=1, le=100),
    ctx: ApiKeyContext = Depends(require_scope("read:events")),
    db: AsyncSession = Depends(get_db)
):
    """Returns endpoint security alerts, ransomware detections, and suspicious telemetry."""
    try:
        stmt = (
            select(EndpointAlert)
            .where(EndpointAlert.organization_id == ctx.organization_id)
            .order_by(EndpointAlert.created_at.desc())
            .limit(limit)
        )
        res = await db.execute(stmt)
        alerts = res.scalars().all()

        event_list = [
            {
                "id": a.id,
                "endpoint_id": a.endpoint_id,
                "alert_type": a.alert_type,
                "title": a.title,
                "severity": a.severity.value if hasattr(a.severity, "value") else str(a.severity),
                "description": a.description,
                "evidence": a.evidence,
                "mitre_tactic": a.mitre_tactic,
                "status": a.status,
                "created_at": a.created_at.isoformat() if a.created_at else None
            }
            for a in alerts
        ]

        data = {
            "organization_id": ctx.organization_id,
            "count": len(event_list),
            "events": event_list
        }
        await log_api_call(request, 200)
        return data
    except Exception as ex:
        await log_api_call(request, 500)
        raise HTTPException(status_code=500, detail=str(ex))


@router.get("/threat-intel")
async def get_public_threat_intel(
    request: Request,
    limit: int = Query(50, ge=1, le=100),
    ctx: ApiKeyContext = Depends(require_scope("read:threat_intel")),
    db: AsyncSession = Depends(get_db)
):
    """Returns threat intelligence indicators, malicious IPs, and vulnerability CVE feeds."""
    try:
        stmt = (
            select(ThreatIndicator)
            .where(ThreatIndicator.organization_id == ctx.organization_id)
            .order_by(ThreatIndicator.last_seen.desc())
            .limit(limit)
        )
        res = await db.execute(stmt)
        indicators = res.scalars().all()

        intel_list = [
            {
                "id": ind.id,
                "indicator_type": ind.indicator_type,
                "value": ind.value,
                "threat_type": ind.threat_type,
                "confidence": ind.confidence,
                "source": ind.source,
                "severity": ind.severity.value if hasattr(ind.severity, "value") else str(ind.severity),
                "last_seen": ind.last_seen.isoformat() if ind.last_seen else None
            }
            for ind in indicators
        ]

        data = {
            "organization_id": ctx.organization_id,
            "count": len(intel_list),
            "threat_indicators": intel_list
        }
        await log_api_call(request, 200)
        return data
    except Exception as ex:
        await log_api_call(request, 500)
        raise HTTPException(status_code=500, detail=str(ex))


@router.get("/reports")
async def get_public_reports(
    request: Request,
    ctx: ApiKeyContext = Depends(require_scope("read:reports")),
    db: AsyncSession = Depends(get_db)
):
    """Returns compliance and security posture reporting summary."""
    try:
        ep_res = await db.execute(select(func.count(Endpoint.id)).where(Endpoint.organization_id == ctx.organization_id))
        total_ep = ep_res.scalar() or 0

        vuln_res = await db.execute(select(func.count(Vulnerability.id)).where(Vulnerability.organization_id == ctx.organization_id))
        total_vuln = vuln_res.scalar() or 0

        inc_res = await db.execute(select(func.count(Incident.id)).where(Incident.organization_id == ctx.organization_id))
        total_inc = inc_res.scalar() or 0

        data = {
            "organization_id": ctx.organization_id,
            "generated_at": utc_now().isoformat(),
            "compliance_summary": {
                "frameworks": ["CIS Benchmarks v8", "NIST CSF 2.0", "ISO 27001"],
                "monitored_workstations": total_ep,
                "known_vulnerabilities": total_vuln,
                "security_incidents_recorded": total_inc,
                "audit_readiness": "HEALTHY" if total_vuln == 0 else "ATTENTION_REQUIRED"
            }
        }
        await log_api_call(request, 200)
        return data
    except Exception as ex:
        await log_api_call(request, 500)
        raise HTTPException(status_code=500, detail=str(ex))


@router.get("/org-stats")
async def get_public_org_stats(
    request: Request,
    ctx: ApiKeyContext = Depends(require_scope("read:overview")),
    db: AsyncSession = Depends(get_db)
):
    """Returns organizational statistics and platform licensing tier details."""
    try:
        org_res = await db.execute(select(Organization).where(Organization.id == ctx.organization_id))
        org = org_res.scalars().first()

        data = {
            "organization_id": ctx.organization_id,
            "name": org.name if org else "Default",
            "tier": "ENTERPRISE",
            "api_rate_limit_per_minute": ctx.key.rate_limit_per_minute,
            "assigned_key_name": ctx.key.name,
            "key_prefix": ctx.key.key_prefix,
            "key_scopes": ctx.key.scopes
        }
        await log_api_call(request, 200)
        return data
    except Exception as ex:
        await log_api_call(request, 500)
        raise HTTPException(status_code=500, detail=str(ex))
