from fastapi import APIRouter, Depends, HTTPException, Body
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone

from app.core.database import get_db
from app.api.deps import get_current_user
from app.models.entities import User, LogEvent, SeverityLevel
from app.services.log_analyzer import LogAnalyzerService

def utc_now():
    return datetime.now(timezone.utc)

router = APIRouter()

@router.post("/analyze")
async def analyze_logs(
    payload: Dict[str, str] = Body(...),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    raw_logs = payload.get("logs", "")
    log_format = payload.get("format", "auto")
    if not raw_logs.strip():
        raise HTTPException(status_code=400, detail="No log content provided.")

    parsed_events = LogAnalyzerService.parse_logs(raw_logs, log_format)

    # Persist parsed log events
    saved_records = []
    for item in parsed_events[:100]:
        event = LogEvent(
            organization_id=current_user.organization_id,
            source=item["source"],
            event_type="SecurityEvent",
            severity=item["severity"],
            raw_message=item["raw_message"][:1000],
            parsed_fields=item["parsed_fields"],
            suspicious_indicators=item["suspicious_indicators"]
        )
        db.add(event)
        saved_records.append(event)

    await db.commit()

    return {
        "total_parsed": len(parsed_events),
        "suspicious_count": sum(1 for e in parsed_events if e["suspicious_indicators"]),
        "events": parsed_events
    }

@router.get("/events")
async def get_log_events(
    severity: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    stmt = select(LogEvent).where(LogEvent.organization_id == current_user.organization_id)
    if severity and severity in [s.value for s in SeverityLevel]:
        stmt = stmt.where(LogEvent.severity == SeverityLevel(severity))

    res = await db.execute(stmt.order_by(LogEvent.timestamp.desc()).limit(50))
    return res.scalars().all()
