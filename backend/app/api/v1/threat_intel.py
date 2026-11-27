from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import List, Optional
from datetime import datetime, timezone

from app.core.database import get_db
from app.api.deps import get_current_user
from app.core.config import settings
from app.models.entities import User, ThreatIndicator, SeverityLevel
from app.schemas.all_schemas import ThreatIndicatorCreate
from app.services.threat_intel_enrichment import enrich_ip_ioc, enrich_hash_ioc, enrich_domain_ioc

def utc_now():
    return datetime.now(timezone.utc)

router = APIRouter()

@router.get("/")
async def list_indicators(
    indicator_type: Optional[str] = None,
    query: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    stmt = select(ThreatIndicator).where(ThreatIndicator.organization_id == current_user.organization_id)
    if indicator_type:
        stmt = stmt.where(ThreatIndicator.indicator_type == indicator_type.lower())
    if query:
        stmt = stmt.where(ThreatIndicator.value.contains(query.strip()))

    res = await db.execute(stmt.order_by(ThreatIndicator.first_seen.desc()))
    return res.scalars().all()

@router.post("/")
async def add_indicator(
    req: ThreatIndicatorCreate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    ioc = ThreatIndicator(
        organization_id=current_user.organization_id,
        indicator_type=req.indicator_type.lower(),
        value=req.value.strip(),
        threat_type=req.threat_type,
        confidence=req.confidence,
        source=req.source,
        severity=req.severity,
        notes=req.notes
    )
    db.add(ioc)
    await db.commit()
    await db.refresh(ioc)
    return ioc

@router.get("/stix-export")
async def export_stix_bundle(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Generates standard STIX 2.1 JSON bundle format for threat intelligence sharing."""
    res = await db.execute(
        select(ThreatIndicator).where(ThreatIndicator.organization_id == current_user.organization_id)
    )
    iocs = res.scalars().all()

    stix_objects = []
    for ioc in iocs:
        stix_objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{ioc.id}",
            "created": ioc.first_seen.isoformat(),
            "modified": ioc.last_seen.isoformat(),
            "name": f"{ioc.threat_type} Indicator: {ioc.value}",
            "pattern": f"[{ioc.indicator_type}:value = '{ioc.value}']",
            "pattern_type": "stix",
            "confidence": ioc.confidence,
            "labels": [ioc.threat_type.lower(), ioc.severity.value.lower()]
        })

    return {
        "type": "bundle",
        "id": f"bundle--cyberguard-{int(utc_now().timestamp())}",
        "objects": stix_objects
    }


# ---------------------------------------------------------------------------
# IOC Enrichment – Phase 4
# ---------------------------------------------------------------------------

@router.post("/{ioc_id}/enrich")
async def enrich_ioc(
    ioc_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Enrich a threat indicator with external data (AbuseIPDB for IPs,
    VirusTotal for hashes, DNS TXT lookup for domains).
    Returns NOT_CONFIGURED when no API key is set — never fabricates data.
    """
    res = await db.execute(
        select(ThreatIndicator).where(
            ThreatIndicator.id == ioc_id,
            ThreatIndicator.organization_id == current_user.organization_id,
        )
    )
    ioc = res.scalars().first()
    if not ioc:
        raise HTTPException(status_code=404, detail="Threat indicator not found.")

    itype = ioc.indicator_type.lower()
    value = ioc.value

    if itype == "ip":
        api_key = settings.ABUSEIPDB_API_KEY or ""
        enrichment = await enrich_ip_ioc(value, api_key)
        if enrichment.get("status") == "ENRICHED":
            ioc.confidence = min(100, ioc.confidence + enrichment.get("abuse_confidence_score", 0) // 10)
            ioc.notes = (ioc.notes or "") + f"\n[AbuseIPDB enrichment] Score: {enrichment.get('abuse_confidence_score')}, ISP: {enrichment.get('isp')}, Country: {enrichment.get('country_code')}"

    elif itype == "hash":
        api_key = settings.VIRUSTOTAL_API_KEY or ""
        enrichment = await enrich_hash_ioc(value, api_key)
        if enrichment.get("status") == "ENRICHED":
            ratio = enrichment.get("detection_ratio", "0/0")
            ioc.notes = (ioc.notes or "") + f"\n[VirusTotal enrichment] Detection ratio: {ratio}, Name: {enrichment.get('meaningful_name')}"

    elif itype == "domain":
        enrichment = await enrich_domain_ioc(value)
        if enrichment.get("status") in ("ENRICHED", "PARTIAL"):
            ioc.notes = (ioc.notes or "") + f"\n[DNS enrichment] IP: {enrichment.get('resolved_ip')}, DMARC: {enrichment.get('dmarc')}"

    else:
        return {"status": "NOT_SUPPORTED", "note": f"Enrichment not available for indicator type '{itype}'."}

    await db.commit()
    return {"ioc_id": ioc_id, "type": itype, "value": value, "enrichment": enrichment}


@router.get("/mitre-mapping")
async def get_mitre_suggestions(
    indicator_type: Optional[str] = None,
    threat_type: Optional[str] = None,
    current_user: User = Depends(get_current_user),
):
    """
    Returns MITRE ATT&CK technique suggestions based on indicator type and threat_type.
    Static knowledge base — no external API call required.
    """
    mapping = {
        "ip": {
            "C2 Beaconing":          [("T1071", "Application Layer Protocol"), ("T1095", "Non-Application Layer Protocol")],
            "Port Scanning":         [("T1046", "Network Service Discovery")],
            "Brute Force Source":    [("T1110", "Brute Force")],
            "default":               [("T1071", "Application Layer Protocol"), ("T1041", "Exfiltration Over C2 Channel")],
        },
        "domain": {
            "Phishing":              [("T1566", "Phishing"), ("T1583.001", "Acquire Infrastructure: Domains")],
            "Phishing Credential Harvester": [("T1566.002", "Spearphishing Link"), ("T1056.003", "Web Portal Capture")],
            "C2 Domain":             [("T1071.001", "Web Protocols"), ("T1568", "Dynamic Resolution")],
            "default":               [("T1566", "Phishing"), ("T1071", "Application Layer Protocol")],
        },
        "hash": {
            "Ransomware Dropper":    [("T1486", "Data Encrypted for Impact"), ("T1490", "Inhibit System Recovery")],
            "Malware":               [("T1059", "Command and Scripting Interpreter"), ("T1055", "Process Injection")],
            "Credential Stealer":    [("T1003", "OS Credential Dumping"), ("T1555", "Credentials from Password Stores")],
            "default":               [("T1204", "User Execution"), ("T1059", "Command and Scripting Interpreter")],
        },
        "url": {
            "default":               [("T1566.002", "Spearphishing Link"), ("T1189", "Drive-by Compromise")],
        },
    }

    itype = (indicator_type or "").lower()
    ttype = (threat_type or "").strip()

    type_map = mapping.get(itype, {})
    techniques = type_map.get(ttype) or type_map.get("default") or []

    return {
        "indicator_type": itype,
        "threat_type": ttype,
        "mitre_techniques": [{"technique_id": t[0], "name": t[1]} for t in techniques],
        "mitre_navigator_url": "https://attack.mitre.org/matrices/enterprise/",
    }
