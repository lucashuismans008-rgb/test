"""
Attack Path Analysis API – Phase 6
Provides read-only attack graph analysis for security risk prioritisation.
"""
from __future__ import annotations

import logging
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.api.deps import get_current_user, require_roles
from app.models.entities import AttackPath, AttackPathNode, AttackPathPriority, User, UserRole
from app.services.attack_path import build_attack_graph, identify_exposed_assets, get_risk_overview

logger = logging.getLogger("CyberGuard.API.AttackPath")
router = APIRouter()


def _require_admin(current_user: User = Depends(get_current_user)):
    if current_user.role not in [UserRole.OWNER, UserRole.ADMIN]:
        raise HTTPException(status_code=403, detail="Admin role required")
    return current_user


def _path_to_dict(p: AttackPath) -> Dict:
    return {
        "id":                p.id,
        "title":             p.title,
        "source_node_id":    p.source_node_id,
        "target_node_id":    p.target_node_id,
        "path_nodes":        p.path_nodes,
        "risk_priority":     p.risk_priority.value if hasattr(p.risk_priority, "value") else p.risk_priority,
        "attack_techniques": p.attack_techniques,
        "remediation_steps": p.remediation_steps,
        "is_active":         p.is_active,
        "analyzed_at":       p.analyzed_at.isoformat() if p.analyzed_at else None,
    }


def _node_to_dict(n: AttackPathNode) -> Dict:
    return {
        "id":           n.id,
        "node_type":    n.node_type,
        "node_ref_id":  n.node_ref_id,
        "label":        n.label,
        "risk_score":   n.risk_score,
        "attributes":   n.attributes,
        "created_at":   n.created_at.isoformat() if n.created_at else None,
    }


@router.get("/paths", summary="List attack paths sorted by risk priority")
async def list_attack_paths(
    priority: Optional[str] = Query(None),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    q = select(AttackPath).where(
        AttackPath.organization_id == current_user.organization_id,
        AttackPath.is_active == True,
    )
    if priority:
        try:
            q = q.where(AttackPath.risk_priority == AttackPathPriority(priority.upper()))
        except ValueError:
            pass

    # Order by priority: CRITICAL > HIGH > MEDIUM > LOW
    result = await db.execute(q)
    paths = result.scalars().all()

    priority_order = {AttackPathPriority.CRITICAL: 0, AttackPathPriority.HIGH: 1,
                      AttackPathPriority.MEDIUM: 2, AttackPathPriority.LOW: 3}
    paths_sorted = sorted(paths, key=lambda p: priority_order.get(p.risk_priority, 99))
    return [_path_to_dict(p) for p in paths_sorted]


@router.get("/paths/{path_id}", summary="Attack path detail with nodes")
async def get_attack_path(
    path_id: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(AttackPath).where(
            AttackPath.id == path_id,
            AttackPath.organization_id == current_user.organization_id,
        )
    )
    path = result.scalar_one_or_none()
    if not path:
        raise HTTPException(status_code=404, detail="Attack path not found")

    # Fetch nodes referenced in path
    nodes = []
    if path.path_nodes:
        for node_id in path.path_nodes:
            nr = await db.execute(
                select(AttackPathNode).where(AttackPathNode.id == node_id)
            )
            node = nr.scalar_one_or_none()
            if node:
                nodes.append(_node_to_dict(node))

    path_dict = _path_to_dict(path)
    path_dict["nodes"] = nodes
    return path_dict


@router.post("/analyze", summary="Trigger attack path re-analysis (admin only)")
async def trigger_analysis(
    admin: User = Depends(_require_admin),
    db: AsyncSession = Depends(get_db),
):
    paths = await build_attack_graph(admin.organization_id, db)
    return {
        "analyzed": True,
        "paths_generated": len(paths),
        "paths": [_path_to_dict(p) for p in paths],
    }


@router.get("/nodes", summary="List attack graph nodes")
async def list_nodes(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(AttackPathNode).where(
            AttackPathNode.organization_id == current_user.organization_id
        ).order_by(AttackPathNode.risk_score.desc()).limit(200)
    )
    return [_node_to_dict(n) for n in result.scalars().all()]


@router.get("/risk-overview", summary="Aggregated risk summary for the organisation")
async def risk_overview(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await get_risk_overview(current_user.organization_id, db)
