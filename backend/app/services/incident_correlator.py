"""
Unified Incident Correlation Engine – Phase 6
Cross-correlates events from EDR, NIDS, Threat Intel, USB and other modules
to produce CorrelatedIncident records.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.models.entities import (
    CorrelatedIncident, NetworkAnomalyEvent, EndpointTimelineEvent,
    ThreatIndicator, Incident, SeverityLevel
)

logger = logging.getLogger("CyberGuard.IncidentCorrelator")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _sev_rank(sev) -> int:
    ranking = {SeverityLevel.CRITICAL: 4, SeverityLevel.HIGH: 3,
               SeverityLevel.MEDIUM: 2, SeverityLevel.LOW: 1}
    return ranking.get(sev, 0)


async def correlate_all_sources(org_id: int, db: AsyncSession) -> List[CorrelatedIncident]:
    """
    Main correlation pipeline. Groups related events by overlapping IPs and
    endpoint identities, producing CorrelatedIncident records.
    Returns list of newly created CorrelatedIncidents.
    """
    # --- Load source data ---
    nids_result = await db.execute(
        select(NetworkAnomalyEvent).where(NetworkAnomalyEvent.organization_id == org_id)
        .order_by(NetworkAnomalyEvent.created_at.desc()).limit(500)
    )
    nids_events = nids_result.scalars().all()

    timeline_result = await db.execute(
        select(EndpointTimelineEvent).where(EndpointTimelineEvent.organization_id == org_id)
        .order_by(EndpointTimelineEvent.timestamp.desc()).limit(500)
    )
    timeline_events = timeline_result.scalars().all()

    ioc_result = await db.execute(
        select(ThreatIndicator).where(ThreatIndicator.organization_id == org_id)
    )
    ioc_list = ioc_result.scalars().all()
    ioc_ips: Set[str] = {i.value for i in ioc_list if i.indicator_type == "ip"}
    ioc_map: Dict[str, ThreatIndicator] = {i.value: i for i in ioc_list if i.indicator_type == "ip"}

    incident_result = await db.execute(
        select(Incident).where(Incident.organization_id == org_id)
        .order_by(Incident.created_at.desc()).limit(200)
    )
    existing_incidents = incident_result.scalars().all()

    created_correlated: List[CorrelatedIncident] = []

    # --- Strategy 1: NIDS event involving a known IOC IP ---
    for event in nids_events:
        matched_ioc = ioc_map.get(event.source_ip) or ioc_map.get(event.destination_ip or "")
        if not matched_ioc:
            continue

        # Check if already correlated
        existing = await db.execute(
            select(CorrelatedIncident).where(
                CorrelatedIncident.organization_id == org_id,
                CorrelatedIncident.status != "RESOLVED",
            )
        )
        existing_records = existing.scalars().all()
        already_exists = any(
            event.id in (r.source_event_ids or {}).get("NIDS", [])
            for r in existing_records
        )
        if already_exists:
            continue

        severity = event.severity if _sev_rank(event.severity) >= _sev_rank(SeverityLevel.HIGH) \
            else SeverityLevel.HIGH

        ci = CorrelatedIncident(
            organization_id    = org_id,
            title              = f"IOC Match + Network Anomaly: {event.source_ip} → {event.anomaly_type.value}",
            severity           = severity,
            status             = "ACTIVE",
            source_modules     = ["NIDS", "THREAT_INTEL"],
            source_event_ids   = {"NIDS": [event.id], "THREAT_INTEL": [matched_ioc.id]},
            related_ips        = list({event.source_ip, event.destination_ip or ""} - {""}),
            related_endpoints  = [],
            related_users      = [],
            evidence_summary   = {
                "nids_anomaly_type":    event.anomaly_type.value,
                "nids_confidence":      event.confidence,
                "ioc_threat_type":      matched_ioc.threat_type,
                "ioc_source":           matched_ioc.source,
                "ioc_confidence":       matched_ioc.confidence,
                "matched_ip":           matched_ioc.value,
            },
            confidence_score   = min(95, (event.confidence + matched_ioc.confidence) // 2 + 10),
            recommended_response = (
                f"Block outbound connections to {matched_ioc.value}. "
                f"Investigate {event.anomaly_type.value} pattern. "
                f"Review firewall rules and endpoint telemetry."
            ),
            mitre_techniques   = [],
        )
        db.add(ci)
        created_correlated.append(ci)

    # --- Strategy 2: Multiple EDR timeline events on same endpoint ---
    endpoint_events: Dict[int, List[EndpointTimelineEvent]] = {}
    for ev in timeline_events:
        endpoint_events.setdefault(ev.endpoint_id, []).append(ev)

    for ep_id, events in endpoint_events.items():
        high_sev = [e for e in events if _sev_rank(e.severity) >= _sev_rank(SeverityLevel.HIGH)]
        if len(high_sev) < 2:
            continue

        # Check dedup
        existing = await db.execute(
            select(CorrelatedIncident).where(
                CorrelatedIncident.organization_id == org_id,
                CorrelatedIncident.status != "RESOLVED",
            )
        )
        existing_records = existing.scalars().all()
        already_exists = any(
            ep_id in (r.related_endpoints or [])
            for r in existing_records
        )
        if already_exists:
            continue

        categories = list({e.event_category for e in high_sev})
        ci = CorrelatedIncident(
            organization_id    = org_id,
            title              = f"Multi-Signal EDR Alert: Endpoint {ep_id} – {', '.join(categories[:3])}",
            severity           = SeverityLevel.HIGH,
            status             = "ACTIVE",
            source_modules     = ["EDR"],
            source_event_ids   = {"EDR": [e.id for e in high_sev[:10]]},
            related_endpoints  = [ep_id],
            related_ips        = [],
            related_users      = [],
            evidence_summary   = {
                "event_categories": categories,
                "total_high_severity_events": len(high_sev),
                "sample_titles": [e.title for e in high_sev[:5]],
            },
            confidence_score   = 80,
            recommended_response = (
                "Investigate endpoint processes and timeline. "
                "Consider isolation if ransomware or C2 activity is confirmed. "
                "Require admin approval before automated response."
            ),
            mitre_techniques   = [],
        )
        db.add(ci)
        created_correlated.append(ci)

    if created_correlated:
        await db.commit()
        for ci in created_correlated:
            await db.refresh(ci)

    logger.info(f"[Correlator] org={org_id} created {len(created_correlated)} correlated incidents")
    return created_correlated
