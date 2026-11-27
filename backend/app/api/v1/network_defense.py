"""
Network Defense API – Phase 6
Provides endpoints for the Network Intrusion Detection System (NIDS).
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.api.deps import get_current_user
from app.models.entities import (
    NetworkAnomalyEvent, NetworkAnomalyType, SeverityLevel, User, UserRole
)
from app.services.network_ids import analyze_network_connections

logger = logging.getLogger("CyberGuard.API.NetworkDefense")
router = APIRouter()


def _require_roles(allowed: List[UserRole]):
    async def _dep(current_user: User = Depends(get_current_user)):
        if current_user.role not in allowed:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return current_user
    return _dep


class ConnectionRecord(BaseModel):
    source_ip: str
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = "TCP"
    timestamp: Optional[Any] = None
    dns_query: Optional[str] = None


class NetworkIngestRequest(BaseModel):
    connections: List[ConnectionRecord]


def _event_to_dict(ev: NetworkAnomalyEvent) -> Dict:
    return {
        "id":                  ev.id,
        "source_ip":           ev.source_ip,
        "destination_ip":      ev.destination_ip,
        "source_port":         ev.source_port,
        "destination_port":    ev.destination_port,
        "protocol":            ev.protocol,
        "anomaly_type":        ev.anomaly_type.value if hasattr(ev.anomaly_type, "value") else ev.anomaly_type,
        "severity":            ev.severity.value if hasattr(ev.severity, "value") else ev.severity,
        "confidence":          ev.confidence,
        "evidence":            ev.evidence,
        "connection_count":    ev.connection_count,
        "time_window_seconds": ev.time_window_seconds,
        "is_blocked":          ev.is_blocked,
        "ioc_match":           ev.ioc_match,
        "created_at":          ev.created_at.isoformat() if ev.created_at else None,
    }


@router.post("/ingest", summary="Ingest raw connection data for NIDS analysis")
async def ingest_connections(
    payload: NetworkIngestRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    connections_data = [c.model_dump() for c in payload.connections]
    events = await analyze_network_connections(
        current_user.organization_id, connections_data, db
    )
    return {
        "analyzed": len(connections_data),
        "anomalies_detected": len(events),
        "events": [_event_to_dict(e) for e in events],
    }


@router.get("/anomalies", summary="List network anomaly events")
async def list_anomalies(
    severity: Optional[str] = Query(None),
    anomaly_type: Optional[str] = Query(None),
    limit: int = Query(100, le=500),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    q = select(NetworkAnomalyEvent).where(
        NetworkAnomalyEvent.organization_id == current_user.organization_id
    ).order_by(NetworkAnomalyEvent.created_at.desc()).limit(limit)

    if severity:
        try:
            q = q.where(NetworkAnomalyEvent.severity == SeverityLevel(severity.upper()))
        except ValueError:
            pass
    if anomaly_type:
        try:
            q = q.where(NetworkAnomalyEvent.anomaly_type == NetworkAnomalyType(anomaly_type.upper()))
        except ValueError:
            pass

    result = await db.execute(q)
    events = result.scalars().all()
    return [_event_to_dict(e) for e in events]


@router.get("/anomalies/{event_id}", summary="Get anomaly event detail")
async def get_anomaly(
    event_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(NetworkAnomalyEvent).where(
            NetworkAnomalyEvent.id == event_id,
            NetworkAnomalyEvent.organization_id == current_user.organization_id,
        )
    )
    ev = result.scalar_one_or_none()
    if not ev:
        raise HTTPException(status_code=404, detail="Anomaly event not found")
    return _event_to_dict(ev)


@router.get("/stats", summary="Network defense aggregated stats")
async def get_network_stats(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    org_id = current_user.organization_id
    result = await db.execute(
        select(NetworkAnomalyEvent).where(
            NetworkAnomalyEvent.organization_id == org_id
        ).order_by(NetworkAnomalyEvent.created_at.desc()).limit(1000)
    )
    events = result.scalars().all()

    type_counts: Dict[str, int] = {}
    top_ips: Dict[str, int] = {}
    sev_counts: Dict[str, int] = {}

    for ev in events:
        at = ev.anomaly_type.value if hasattr(ev.anomaly_type, "value") else str(ev.anomaly_type)
        type_counts[at] = type_counts.get(at, 0) + 1
        top_ips[ev.source_ip] = top_ips.get(ev.source_ip, 0) + 1
        sv = ev.severity.value if hasattr(ev.severity, "value") else str(ev.severity)
        sev_counts[sv] = sev_counts.get(sv, 0) + 1

    sorted_ips = sorted(top_ips.items(), key=lambda x: x[1], reverse=True)[:10]
    return {
        "total_anomalies":        len(events),
        "anomaly_type_breakdown": type_counts,
        "severity_breakdown":     sev_counts,
        "top_attacking_ips":      [{"ip": ip, "count": c} for ip, c in sorted_ips],
    }


@router.get("/beaconing", summary="Beaconing detection results")
async def get_beaconing(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(NetworkAnomalyEvent).where(
            NetworkAnomalyEvent.organization_id == current_user.organization_id,
            NetworkAnomalyEvent.anomaly_type == NetworkAnomalyType.BEACONING,
        ).order_by(NetworkAnomalyEvent.created_at.desc()).limit(100)
    )
    return [_event_to_dict(e) for e in result.scalars().all()]


@router.get("/port-scans", summary="Port scan detection results")
async def get_port_scans(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(NetworkAnomalyEvent).where(
            NetworkAnomalyEvent.organization_id == current_user.organization_id,
            NetworkAnomalyEvent.anomaly_type == NetworkAnomalyType.PORT_SCAN,
        ).order_by(NetworkAnomalyEvent.created_at.desc()).limit(100)
    )
    return [_event_to_dict(e) for e in result.scalars().all()]


@router.get("/dns-anomalies", summary="DNS anomaly records")
async def get_dns_anomalies(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(NetworkAnomalyEvent).where(
            NetworkAnomalyEvent.organization_id == current_user.organization_id,
            NetworkAnomalyEvent.anomaly_type == NetworkAnomalyType.DNS_TUNNELING,
        ).order_by(NetworkAnomalyEvent.created_at.desc()).limit(100)
    )
    return [_event_to_dict(e) for e in result.scalars().all()]
