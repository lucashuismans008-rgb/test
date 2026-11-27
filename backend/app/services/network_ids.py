"""
Network Intrusion Detection Service – Phase 6
Analyses raw connection data to detect port scans, beaconing, DNS tunnelling,
C2 patterns and connection floods using documented heuristics.
"""
from __future__ import annotations

import logging
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.models.entities import (
    NetworkAnomalyEvent, NetworkAnomalyType, SeverityLevel, ThreatIndicator
)

logger = logging.getLogger("CyberGuard.NetworkIDS")

# Ports associated with known C2 frameworks / RATs
C2_PORTS = {4444, 5555, 6666, 7777, 8888, 9999, 1337, 31337, 4000, 6000, 1234}
# Ports that should almost never receive unsolicited outbound traffic
UNUSUAL_PORTS = {23, 69, 135, 139, 445, 1900, 11211, 27017, 6379}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


# ───────────────────────── detection helpers ────────────────────────────────

def _detect_port_scan(org_id: int, connections: List[Dict]) -> List[Dict]:
    """Return anomaly dicts for sources that probed > 15 unique destination ports."""
    anomalies: List[Dict] = []
    source_ports: Dict[str, set] = defaultdict(set)
    source_conns: Dict[str, List[Dict]] = defaultdict(list)

    for conn in connections:
        src = conn.get("source_ip", "")
        dport = conn.get("destination_port")
        if src and dport:
            source_ports[src].add(int(dport))
            source_conns[src].append(conn)

    for src, ports in source_ports.items():
        if len(ports) > 15:
            conns = source_conns[src]
            dest_ips = list({c.get("destination_ip", "") for c in conns})
            anomalies.append({
                "organization_id":     org_id,
                "source_ip":           src,
                "destination_ip":      dest_ips[0] if dest_ips else None,
                "anomaly_type":        NetworkAnomalyType.PORT_SCAN,
                "severity":            SeverityLevel.HIGH,
                "confidence":          90,
                "connection_count":    len(conns),
                "time_window_seconds": 60,
                "evidence": {
                    "unique_ports_scanned": len(ports),
                    "sample_ports":         sorted(ports)[:20],
                    "destination_ips":      dest_ips[:10],
                    "detection_rule":       "More than 15 unique destination ports from single source in time window",
                },
            })
    return anomalies


def _detect_beaconing(org_id: int, connections: List[Dict]) -> List[Dict]:
    """
    Detect beaconing: same source → same destination with ≥ 5 connections at
    suspiciously regular intervals (std-dev < 20 % of mean inter-arrival time).
    """
    anomalies: List[Dict] = []
    pair_times: Dict[tuple, List[float]] = defaultdict(list)

    for conn in connections:
        src   = conn.get("source_ip", "")
        dst   = conn.get("destination_ip", "")
        ts_raw = conn.get("timestamp")
        if not (src and dst and ts_raw):
            continue
        try:
            if isinstance(ts_raw, (int, float)):
                ts = float(ts_raw)
            else:
                ts = datetime.fromisoformat(str(ts_raw)).timestamp()
            pair_times[(src, dst)].append(ts)
        except Exception:
            continue

    for (src, dst), times in pair_times.items():
        if len(times) < 5:
            continue
        times_sorted = sorted(times)
        intervals = [times_sorted[i + 1] - times_sorted[i] for i in range(len(times_sorted) - 1)]
        if not intervals:
            continue
        mean_interval = sum(intervals) / len(intervals)
        if mean_interval < 1:
            continue
        variance = sum((x - mean_interval) ** 2 for x in intervals) / len(intervals)
        std_dev = variance ** 0.5
        jitter_ratio = std_dev / mean_interval if mean_interval else 1.0

        if jitter_ratio < 0.20:   # very regular → beaconing
            anomalies.append({
                "organization_id":     org_id,
                "source_ip":           src,
                "destination_ip":      dst,
                "anomaly_type":        NetworkAnomalyType.BEACONING,
                "severity":            SeverityLevel.HIGH,
                "confidence":          85,
                "connection_count":    len(times),
                "time_window_seconds": int(times_sorted[-1] - times_sorted[0]) or 60,
                "evidence": {
                    "mean_interval_seconds": round(mean_interval, 2),
                    "std_dev_seconds":       round(std_dev, 2),
                    "jitter_ratio":          round(jitter_ratio, 4),
                    "beacon_count":          len(times),
                    "detection_rule":        "Regular-interval connections with jitter ratio < 20%",
                },
            })
    return anomalies


def _detect_dns_anomalies(org_id: int, connections: List[Dict]) -> List[Dict]:
    """Detect suspiciously long DNS queries (potential DNS tunnelling)."""
    anomalies: List[Dict] = []
    for conn in connections:
        dns_query = conn.get("dns_query", "")
        if not dns_query:
            continue
        # Flag queries with excessive label length or many subdomains
        labels   = dns_query.rstrip(".").split(".")
        max_label = max((len(l) for l in labels), default=0)
        num_labels = len(labels)
        total_len  = len(dns_query)

        is_suspicious = (
            total_len > 100
            or max_label > 50
            or num_labels > 8
            or bool(re.search(r'[A-Za-z0-9+/]{30,}', dns_query))  # base64-ish payload
        )
        if is_suspicious:
            anomalies.append({
                "organization_id":     org_id,
                "source_ip":           conn.get("source_ip", "unknown"),
                "destination_ip":      conn.get("destination_ip"),
                "destination_port":    53,
                "protocol":            "DNS",
                "anomaly_type":        NetworkAnomalyType.DNS_TUNNELING,
                "severity":            SeverityLevel.HIGH,
                "confidence":          80,
                "connection_count":    1,
                "time_window_seconds": 1,
                "evidence": {
                    "query":          dns_query,
                    "total_length":   total_len,
                    "label_count":    num_labels,
                    "max_label_len":  max_label,
                    "detection_rule": "DNS query exceeds safe length thresholds or contains base64-like payload",
                },
            })
    return anomalies


def _detect_c2_patterns(org_id: int, connections: List[Dict]) -> List[Dict]:
    """Detect connections to known C2 ports."""
    anomalies: List[Dict] = []
    for conn in connections:
        dport = conn.get("destination_port")
        if dport and int(dport) in C2_PORTS:
            anomalies.append({
                "organization_id":     org_id,
                "source_ip":           conn.get("source_ip", "unknown"),
                "destination_ip":      conn.get("destination_ip"),
                "source_port":         conn.get("source_port"),
                "destination_port":    int(dport),
                "protocol":            conn.get("protocol", "TCP"),
                "anomaly_type":        NetworkAnomalyType.C2_PATTERN,
                "severity":            SeverityLevel.CRITICAL,
                "confidence":          88,
                "connection_count":    1,
                "time_window_seconds": 1,
                "evidence": {
                    "destination_port": int(dport),
                    "known_c2_ports":   sorted(C2_PORTS),
                    "detection_rule":   "Connection to port associated with known C2/RAT frameworks",
                },
            })
    return anomalies


def _detect_connection_flood(org_id: int, connections: List[Dict]) -> List[Dict]:
    """Detect a single source generating ≥ 100 connections."""
    anomalies: List[Dict] = []
    source_counts: Dict[str, int] = defaultdict(int)
    for conn in connections:
        src = conn.get("source_ip", "")
        if src:
            source_counts[src] += 1

    for src, count in source_counts.items():
        if count >= 100:
            anomalies.append({
                "organization_id":     org_id,
                "source_ip":           src,
                "anomaly_type":        NetworkAnomalyType.CONN_FLOOD,
                "severity":            SeverityLevel.HIGH,
                "confidence":          92,
                "connection_count":    count,
                "time_window_seconds": 60,
                "evidence": {
                    "connection_count": count,
                    "detection_rule":   "Single source IP generated >= 100 connections in time window",
                },
            })
    return anomalies


# ───────────────────────── IOC correlation ──────────────────────────────────

async def correlate_with_iocs(
    org_id: int,
    ip: Optional[str],
    domain: Optional[str],
    db: AsyncSession,
) -> List[Dict]:
    """Return matching ThreatIndicator records for a given IP or domain."""
    matches: List[Dict] = []
    if not (ip or domain):
        return matches

    q = select(ThreatIndicator).where(
        ThreatIndicator.organization_id == org_id,
    )
    result = await db.execute(q)
    indicators = result.scalars().all()

    for ind in indicators:
        if ip and ind.indicator_type == "ip" and ind.value == ip:
            matches.append({"id": ind.id, "type": "ip", "value": ind.value,
                            "threat_type": ind.threat_type, "confidence": ind.confidence})
        if domain and ind.indicator_type == "domain" and ind.value == domain:
            matches.append({"id": ind.id, "type": "domain", "value": ind.value,
                            "threat_type": ind.threat_type, "confidence": ind.confidence})
    return matches


# ───────────────────────── main entry point ─────────────────────────────────

async def analyze_network_connections(
    org_id: int,
    connections_data: List[Dict[str, Any]],
    db: AsyncSession,
) -> List[NetworkAnomalyEvent]:
    """
    Run all detection rules against the supplied connection list and persist
    any new NetworkAnomalyEvent records. Returns the created events.
    """
    all_anomaly_dicts: List[Dict] = []
    all_anomaly_dicts.extend(_detect_port_scan(org_id, connections_data))
    all_anomaly_dicts.extend(_detect_beaconing(org_id, connections_data))
    all_anomaly_dicts.extend(_detect_dns_anomalies(org_id, connections_data))
    all_anomaly_dicts.extend(_detect_c2_patterns(org_id, connections_data))
    all_anomaly_dicts.extend(_detect_connection_flood(org_id, connections_data))

    created: List[NetworkAnomalyEvent] = []
    for ad in all_anomaly_dicts:
        # IOC correlation
        ioc_hits = await correlate_with_iocs(
            org_id, ad.get("source_ip"), ad.get("destination_ip"), db
        )
        event = NetworkAnomalyEvent(
            organization_id     = ad["organization_id"],
            source_ip           = ad.get("source_ip", ""),
            destination_ip      = ad.get("destination_ip"),
            source_port         = ad.get("source_port"),
            destination_port    = ad.get("destination_port"),
            protocol            = ad.get("protocol", "TCP"),
            anomaly_type        = ad["anomaly_type"],
            severity            = ad.get("severity", SeverityLevel.MEDIUM),
            confidence          = ad.get("confidence", 75),
            evidence            = ad.get("evidence", {}),
            connection_count    = ad.get("connection_count", 1),
            time_window_seconds = ad.get("time_window_seconds", 60),
            ioc_match           = {"matches": ioc_hits} if ioc_hits else {},
        )
        db.add(event)
        created.append(event)

    if created:
        await db.commit()
        for ev in created:
            await db.refresh(ev)

    logger.info(f"[NIDS] org={org_id} analysed {len(connections_data)} connections → "
                f"{len(created)} anomalies")
    return created
