"""
Attack Path Analysis Engine – Phase 6
Read-only graph analysis of asset exposure, privilege escalation risks
and vulnerable network relationships. No exploitation performed.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.models.entities import (
    Asset, Vulnerability, User, Endpoint,
    AttackPath, AttackPathNode, AttackPathPriority
)

logger = logging.getLogger("CyberGuard.AttackPath")


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


MITRE_MAP: Dict[str, List[str]] = {
    "EXPOSED_ASSET":          ["T1190", "T1133"],
    "PRIVILEGE_ESCALATION":   ["T1068", "T1078"],
    "LATERAL_MOVEMENT":       ["T1021", "T1550"],
    "VULNERABLE_SERVICE":     ["T1203", "T1190"],
    "EXCESSIVE_PERMISSIONS":  ["T1078.003"],
}


def _priority_from_risk(risk_score: float) -> AttackPathPriority:
    if risk_score >= 8.0:
        return AttackPathPriority.CRITICAL
    if risk_score >= 6.0:
        return AttackPathPriority.HIGH
    if risk_score >= 3.0:
        return AttackPathPriority.MEDIUM
    return AttackPathPriority.LOW


async def build_attack_graph(org_id: int, db: AsyncSession) -> List[AttackPath]:
    """
    Build attack paths from analysing assets, vulnerabilities and user privileges.
    Returns list of newly created/updated AttackPath records.
    """
    # Fetch org data
    assets_result = await db.execute(
        select(Asset).where(Asset.organization_id == org_id)
    )
    assets = assets_result.scalars().all()

    vulns_result = await db.execute(
        select(Vulnerability).where(Vulnerability.organization_id == org_id)
    )
    vulnerabilities = vulns_result.scalars().all()

    users_result = await db.execute(
        select(User).where(User.organization_id == org_id)
    )
    users = users_result.scalars().all()

    # Group vulnerabilities by asset
    vuln_by_asset: Dict[int, List[Vulnerability]] = {}
    for v in vulnerabilities:
        vuln_by_asset.setdefault(v.asset_id, []).append(v)

    created_paths: List[AttackPath] = []
    now = utc_now()

    for asset in assets:
        asset_vulns = vuln_by_asset.get(asset.id, [])
        critical_vulns = [v for v in asset_vulns if getattr(v, "severity", "").upper() == "CRITICAL"]
        high_vulns     = [v for v in asset_vulns if getattr(v, "severity", "").upper() == "HIGH"]

        if not (critical_vulns or high_vulns):
            continue

        # Compute combined risk score
        risk_score = min(
            10.0,
            (len(critical_vulns) * 3.0 + len(high_vulns) * 1.5 + asset.risk_score) / 2
        )
        priority = _priority_from_risk(risk_score)

        # Source node: internet exposure
        src_node = AttackPathNode(
            organization_id = org_id,
            node_type       = "EXPOSURE_POINT",
            node_ref_id     = "INTERNET",
            label           = "Internet / External Actor",
            risk_score      = 10.0,
            attributes      = {"description": "External threat actor or automated scanner"},
        )
        db.add(src_node)

        # Target node: vulnerable asset
        tgt_node = AttackPathNode(
            organization_id = org_id,
            node_type       = "ASSET",
            node_ref_id     = str(asset.id),
            label           = f"{asset.name} ({asset.type.value if hasattr(asset.type, 'value') else asset.type})",
            risk_score      = risk_score,
            attributes      = {
                "target":     asset.target,
                "criticality": asset.criticality,
                "critical_vulns": len(critical_vulns),
                "high_vulns":    len(high_vulns),
            },
        )
        db.add(tgt_node)
        await db.flush()  # populate IDs

        techniques = MITRE_MAP.get("EXPOSED_ASSET", [])
        if critical_vulns:
            techniques += MITRE_MAP.get("VULNERABLE_SERVICE", [])

        remediation: List[str] = []
        for v in critical_vulns[:3]:
            remediation.append(f"Patch critical vulnerability: {getattr(v, 'cve_id', 'N/A')} – {v.title[:80]}")
        for v in high_vulns[:2]:
            remediation.append(f"Remediate high vulnerability: {getattr(v, 'cve_id', 'N/A')} – {v.title[:80]}")
        if not remediation:
            remediation.append("Review asset exposure and apply security patches")

        path = AttackPath(
            organization_id   = org_id,
            title             = f"External → {asset.name}: {len(critical_vulns)}C/{len(high_vulns)}H vulnerabilities",
            source_node_id    = src_node.id,
            target_node_id    = tgt_node.id,
            path_nodes        = [src_node.id, tgt_node.id],
            risk_priority     = priority,
            attack_techniques = list(set(techniques)),
            remediation_steps = remediation,
            is_active         = True,
            analyzed_at       = now,
        )
        db.add(path)
        created_paths.append(path)

    # Privilege escalation paths: admin users with weak controls
    admin_users = [u for u in users if (u.role.value if hasattr(u.role, 'value') else str(u.role)) in ("Administrator", "Owner", "admin", "owner")]
    for user in admin_users:
        if user.totp_enabled:
            continue   # MFA enabled – lower risk
        path = AttackPath(
            organization_id   = org_id,
            title             = f"Privilege Escalation Risk: {user.email} (admin, no MFA)",
            source_node_id    = None,
            target_node_id    = None,
            path_nodes        = [],
            risk_priority     = AttackPathPriority.HIGH,
            attack_techniques = MITRE_MAP["PRIVILEGE_ESCALATION"],
            remediation_steps = [
                f"Enable TOTP MFA for administrator account {user.email}",
                "Enforce MFA for all privileged accounts in organization settings",
                "Review admin account activity and enforce least-privilege principle",
            ],
            is_active         = True,
            analyzed_at       = now,
        )
        db.add(path)
        created_paths.append(path)

    if created_paths:
        await db.commit()
        for p in created_paths:
            await db.refresh(p)

    logger.info(f"[AttackPath] org={org_id} generated {len(created_paths)} attack paths")
    return created_paths


async def identify_exposed_assets(org_id: int, db: AsyncSession) -> List[Dict]:
    """Return assets with exposure scores, sorted by risk."""
    result = await db.execute(
        select(Asset).where(Asset.organization_id == org_id)
    )
    assets = result.scalars().all()
    return sorted(
        [
            {
                "id":          a.id,
                "name":        a.name,
                "type":        a.type.value if hasattr(a.type, "value") else str(a.type),
                "target":      a.target,
                "risk_score":  a.risk_score,
                "criticality": a.criticality,
                "exposure_score": a.exposure_score,
            }
            for a in assets
        ],
        key=lambda x: x["risk_score"],
        reverse=True,
    )


async def get_risk_overview(org_id: int, db: AsyncSession) -> Dict:
    """Compute aggregated risk metrics for the organization."""
    assets_result    = await db.execute(select(Asset).where(Asset.organization_id == org_id))
    assets           = assets_result.scalars().all()
    vulns_result     = await db.execute(select(Vulnerability).where(Vulnerability.organization_id == org_id))
    vulnerabilities  = vulns_result.scalars().all()
    paths_result     = await db.execute(select(AttackPath).where(AttackPath.organization_id == org_id, AttackPath.is_active == True))
    paths            = paths_result.scalars().all()

    critical_paths = sum(1 for p in paths if p.risk_priority == AttackPathPriority.CRITICAL)
    high_paths     = sum(1 for p in paths if p.risk_priority == AttackPathPriority.HIGH)
    critical_vulns = sum(1 for v in vulnerabilities if getattr(v, "severity", "").upper() == "CRITICAL")
    high_vulns     = sum(1 for v in vulnerabilities if getattr(v, "severity", "").upper() == "HIGH")

    # Overall org risk: weighted average
    overall = min(100, critical_paths * 15 + high_paths * 8 + critical_vulns * 3 + high_vulns * 1)

    return {
        "overall_risk_score": overall,
        "total_assets":        len(assets),
        "total_vulnerabilities": len(vulnerabilities),
        "critical_vulnerabilities": critical_vulns,
        "high_vulnerabilities":    high_vulns,
        "attack_paths_total":      len(paths),
        "critical_paths":          critical_paths,
        "high_paths":              high_paths,
        "top_exposed_assets":      sorted(
            [{"id": a.id, "name": a.name, "risk_score": a.risk_score} for a in assets],
            key=lambda x: x["risk_score"], reverse=True
        )[:10],
    }
