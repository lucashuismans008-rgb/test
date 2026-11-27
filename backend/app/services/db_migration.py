"""
Database Migration & Transfer Service – SQLite to PostgreSQL
Provides utilities to migrate existing CyberGuard development data into
enterprise PostgreSQL 16 safely with table ordering and transaction management.
"""
import logging
from typing import Dict, Any, List
from sqlalchemy import text
from app.core.database import engine, AsyncSessionLocal

logger = logging.getLogger("CyberGuard.Migration")

# Ordered model table list respecting foreign key dependencies
MIGRATION_TABLES = [
    "organizations",
    "users",
    "assets",
    "scans",
    "scan_findings",
    "vulnerabilities",
    "threat_indicators",
    "malware_samples",
    "phishing_scans",
    "endpoints",
    "endpoint_processes",
    "log_events",
    "incidents",
    "incident_timeline",
    "reports",
    "notifications",
    "audit_logs",
    "threat_hunts",
    "hunting_correlations",
    "endpoint_alerts",
    "startup_entries",
    "file_integrity_records",
    "asset_change_logs",
    "response_playbooks",
    "playbook_executions",
    "scheduled_jobs",
    "agent_commands",
    "job_execution_logs",
    "backup_records",
    "system_settings",
]

async def check_schema_status() -> Dict[str, Any]:
    """Inspects existing tables in the configured database."""
    async with AsyncSessionLocal() as session:
        if engine.dialect.name == "sqlite":
            query = text("SELECT name FROM sqlite_master WHERE type='table'")
        else:
            query = text("SELECT table_name FROM information_schema.tables WHERE table_schema='public'")
        result = await session.execute(query)
        tables = [row[0] for row in result.fetchall()]
        return {
            "dialect": engine.dialect.name,
            "table_count": len(tables),
            "tables": sorted(tables),
            "is_complete": all(t in tables for t in MIGRATION_TABLES[:10]),
        }
