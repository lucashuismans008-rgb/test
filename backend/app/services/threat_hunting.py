import logging
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone, timedelta
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy import or_, desc

from app.models.entities import (
    ThreatHunt, HuntingCorrelation, Endpoint, EndpointProcess,
    LogEvent, ThreatIndicator, EndpointAlert, StartupEntry,
    FileIntegrityRecord, Incident, SeverityLevel
)

logger = logging.getLogger("CyberGuard.ThreatHunting")

def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)

class ThreatHuntingService:
    """
    Advanced Threat Hunting & Correlation Engine.
    Correlates Windows process telemetry, security logs, failed logins,
    suspicious IPs, DNS events, firewall flows, file hashes, and endpoint alerts.
    """

    @staticmethod
    async def run_correlation_hunt(
        db: AsyncSession,
        organization_id: int,
        hypothesis: str,
        title: str,
        target_entity: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Executes a cross-telemetry correlation sweep across endpoint processes,
        security events, DNS queries, firewall flows, and threat indicators.
        Produces structured timeline nodes and relationship edges.
        """
        correlated_events = []
        relationships = []
        confidence_weights = []

        query_str = target_entity.strip().lower() if target_entity else ""

        # 1. Inspect Windows Process Telemetry
        proc_stmt = (
            select(EndpointProcess, Endpoint)
            .join(Endpoint, EndpointProcess.endpoint_id == Endpoint.id)
            .where(Endpoint.organization_id == organization_id)
        )
        if query_str:
            proc_stmt = proc_stmt.where(
                or_(
                    EndpointProcess.name.ilike(f"%{query_str}%"),
                    EndpointProcess.path.ilike(f"%{query_str}%"),
                    EndpointProcess.flags.ilike(f"%{query_str}%")
                )
            )
        else:
            # Look for common offensive or living-off-the-land binaries
            proc_stmt = proc_stmt.where(
                or_(
                    EndpointProcess.is_suspicious == True,
                    EndpointProcess.name.ilike("%powershell%"),
                    EndpointProcess.name.ilike("%cmd.exe%"),
                    EndpointProcess.name.ilike("%vssadmin%"),
                    EndpointProcess.name.ilike("%procdump%"),
                    EndpointProcess.name.ilike("%rundll32%"),
                    EndpointProcess.name.ilike("%certutil%"),
                    EndpointProcess.name.ilike("%mimikatz%")
                )
            )

        proc_res = await db.execute(proc_stmt.limit(15))
        proc_rows = proc_res.all()

        for proc, ep in proc_rows:
            confidence = 90.0 if proc.is_suspicious else 75.0
            confidence_weights.append(confidence)
            event_id = f"proc-{proc.id}"
            
            node = {
                "event_category": "process",
                "entity_key": f"PID:{proc.pid}",
                "entity_value": f"{proc.name} on {ep.hostname}",
                "evidence": f"Executable '{proc.path}' invoked by user '{proc.username}'. CPU: {proc.cpu_percent}%, Memory: {proc.memory_mb}MB. Flags: {proc.flags or 'Standard execution'}",
                "confidence_level": "Confirmed" if proc.is_suspicious else "High",
                "confidence_score": confidence,
                "timestamp": ep.last_seen.isoformat(),
                "relationships": [
                    {"target": ep.hostname, "type": "executed_on", "direction": "outbound"}
                ]
            }
            correlated_events.append(node)
            relationships.append({"source": f"PID:{proc.pid}", "target": ep.hostname, "relation": "HOSTED_ON"})

        # 2. Inspect Security Events & Failed Logins & Firewall Flows
        log_stmt = (
            select(LogEvent)
            .where(LogEvent.organization_id == organization_id)
            .order_by(desc(LogEvent.timestamp))
            .limit(30)
        )
        log_res = await db.execute(log_stmt)
        logs = log_res.scalars().all()

        for log in logs:
            is_match = False
            ev_category = "security_event"
            raw_lower = log.raw_message.lower()

            if query_str and query_str in raw_lower:
                is_match = True
            elif "fail" in raw_lower or "unauthorized" in raw_lower or "denied" in raw_lower:
                ev_category = "failed_login"
                is_match = True
            elif log.source == "Firewall" or "flow" in log.event_type.lower():
                ev_category = "firewall"
                is_match = True
            elif "dns" in raw_lower or log.source == "DNSInspection":
                ev_category = "dns"
                is_match = True

            if is_match or (log.suspicious_indicators and len(log.suspicious_indicators) > 0):
                conf = 85.0 if log.severity in [SeverityLevel.HIGH, SeverityLevel.CRITICAL] else 65.0
                confidence_weights.append(conf)

                fields = log.parsed_fields or {}
                src_ip = fields.get("src_ip", "Unknown")
                dst_ip = fields.get("dst_ip", "Unknown")

                rel_list = []
                if src_ip != "Unknown" and dst_ip != "Unknown":
                    rel_list.append({"target": dst_ip, "type": "traffic_flow", "protocol": fields.get("proto", "IP")})
                    relationships.append({"source": src_ip, "target": dst_ip, "relation": "SENT_TRAFFIC_TO"})

                correlated_events.append({
                    "event_category": ev_category,
                    "entity_key": f"Log:{log.id}",
                    "entity_value": f"{log.source} - {log.event_type}",
                    "evidence": log.raw_message + (f" Indicators: {', '.join(log.suspicious_indicators)}" if log.suspicious_indicators else ""),
                    "confidence_level": "High" if conf >= 80 else "Medium",
                    "confidence_score": conf,
                    "timestamp": log.timestamp.isoformat(),
                    "relationships": rel_list
                })

        # 3. Correlate with Known Threat Indicators (IPs, Hashes, Domains)
        ioc_stmt = select(ThreatIndicator).where(ThreatIndicator.organization_id == organization_id)
        ioc_res = await db.execute(ioc_stmt)
        iocs = ioc_res.scalars().all()

        for ioc in iocs:
            confidence_weights.append(float(ioc.confidence))
            category = "suspicious_ip" if ioc.indicator_type == "ip" else ("file_hash" if ioc.indicator_type == "hash" else "dns")
            correlated_events.append({
                "event_category": category,
                "entity_key": f"{ioc.indicator_type.upper()}:{ioc.value}",
                "entity_value": f"{ioc.threat_type} ({ioc.source})",
                "evidence": f"Intelligence source flagged indicator with confidence {ioc.confidence}%. Severity: {ioc.severity.value}. Notes: {ioc.notes or 'Known adversary artifact'}",
                "confidence_level": "Confirmed" if ioc.confidence >= 90 else "High",
                "confidence_score": float(ioc.confidence),
                "timestamp": ioc.last_seen.isoformat(),
                "relationships": [{"target": ioc.value, "type": "matched_indicator"}]
            })

        # 4. Correlate with Active Endpoint Alerts
        alert_stmt = (
            select(EndpointAlert, Endpoint)
            .join(Endpoint, EndpointAlert.endpoint_id == Endpoint.id)
            .where(EndpointAlert.organization_id == organization_id)
            .limit(10)
        )
        alert_res = await db.execute(alert_stmt)
        for alert, ep in alert_res.all():
            confidence_weights.append(90.0)
            correlated_events.append({
                "event_category": "endpoint_alert",
                "entity_key": f"Alert:{alert.id}",
                "entity_value": f"{alert.title} [{alert.mitre_tactic or 'Execution'}]",
                "evidence": f"{alert.description}. Evidence: {alert.evidence}",
                "confidence_level": "High",
                "confidence_score": 90.0,
                "timestamp": alert.created_at.isoformat(),
                "relationships": [{"target": ep.hostname, "type": "triggered_on"}]
            })
            relationships.append({"source": ep.hostname, "target": alert.title, "relation": "TRIGGERED_ALERT"})

        # Calculate Overall Confidence
        avg_confidence = round(sum(confidence_weights) / len(confidence_weights), 1) if confidence_weights else 70.0
        confidence_label = "Confirmed" if avg_confidence >= 88.0 else ("High" if avg_confidence >= 75.0 else "Medium")

        # Create Persistent Threat Hunt Record
        hunt = ThreatHunt(
            organization_id=organization_id,
            title=title,
            hypothesis=hypothesis,
            status="ACTIVE",
            target_type="CROSS_CORRELATION",
            confidence=confidence_label,
            findings_count=len(correlated_events),
            summary=f"Automated correlation aggregated {len(correlated_events)} telemetry nodes with {avg_confidence}% overall confidence."
        )
        db.add(hunt)
        await db.flush()

        for ev in correlated_events:
            corr_entry = HuntingCorrelation(
                hunt_id=hunt.id,
                organization_id=organization_id,
                event_category=ev["event_category"],
                entity_key=ev["entity_key"],
                entity_value=ev["entity_value"],
                evidence=ev["evidence"],
                confidence_level=ev["confidence_level"],
                confidence_score=ev["confidence_score"],
                relationships=ev["relationships"],
                timestamp=datetime.fromisoformat(ev["timestamp"]) if isinstance(ev["timestamp"], str) else utc_now()
            )
            db.add(corr_entry)

        await db.commit()
        await db.refresh(hunt)

        return {
            "hunt_id": hunt.id,
            "title": hunt.title,
            "hypothesis": hunt.hypothesis,
            "confidence": confidence_label,
            "confidence_score": avg_confidence,
            "findings_count": len(correlated_events),
            "timeline": correlated_events,
            "graph_relationships": relationships
        }
