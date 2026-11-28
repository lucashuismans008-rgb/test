from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import declarative_base
from sqlalchemy import text
import time
import logging
from typing import Dict, Any

from app.core.config import settings

logger = logging.getLogger("CyberGuard.Database")

# Normalize DATABASE_URL for async drivers (asyncpg for postgres, aiosqlite for sqlite)
raw_url = settings.DATABASE_URL
if raw_url.startswith("postgresql://"):
    db_url = raw_url.replace("postgresql://", "postgresql+asyncpg://", 1)
elif raw_url.startswith("postgres://"):
    db_url = raw_url.replace("postgres://", "postgresql+asyncpg://", 1)
elif raw_url.startswith("sqlite://") and not raw_url.startswith("sqlite+aiosqlite://"):
    db_url = raw_url.replace("sqlite://", "sqlite+aiosqlite://", 1)
else:
    db_url = raw_url

# Engine configuration with sqlite or postgresql connection pooling
engine_kwargs: Dict[str, Any] = {
    "echo": False,
    "future": True,
}

if db_url.startswith("sqlite"):
    engine_kwargs["connect_args"] = {"check_same_thread": False}
else:
    # PostgreSQL production connection pooling
    engine_kwargs["pool_size"] = settings.DB_POOL_SIZE
    engine_kwargs["max_overflow"] = settings.DB_MAX_OVERFLOW
    engine_kwargs["pool_recycle"] = settings.DB_POOL_RECYCLE
    engine_kwargs["pool_pre_ping"] = settings.DB_POOL_PRE_PING
    engine_kwargs["pool_timeout"] = settings.DB_POOL_TIMEOUT

engine = create_async_engine(
    db_url,
    **engine_kwargs
)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False
)

Base = declarative_base()


async def get_db():
    async with AsyncSessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()


async def init_db():
    """Initializes all tables using SQLAlchemy metadata (PostgreSQL + SQLite compatible)."""
    # Import all models so SQLAlchemy metadata is fully populated before create_all
    import app.models.entities  # noqa: F401

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    # For existing SQLite databases: add columns that may be missing (safe no-op on PostgreSQL
    # because create_all already created the full schema from the model definitions above)
    if db_url.startswith("sqlite"):
        async with engine.begin() as conn:
            for col_sql in [
                "ALTER TABLE users ADD COLUMN must_change_password BOOLEAN DEFAULT 0",
                "ALTER TABLE users ADD COLUMN totp_secret VARCHAR(64)",
                "ALTER TABLE users ADD COLUMN totp_enabled BOOLEAN DEFAULT 0",
                "ALTER TABLE endpoint_processes ADD COLUMN ppid INTEGER",
                "ALTER TABLE endpoint_processes ADD COLUMN parent_name VARCHAR(255)",
                "ALTER TABLE endpoint_processes ADD COLUMN anomaly_type VARCHAR(128)",
                "ALTER TABLE incidents ADD COLUMN correlation_data TEXT",
                "ALTER TABLE incidents ADD COLUMN related_endpoints TEXT",
                "ALTER TABLE incidents ADD COLUMN related_ips TEXT",
                "ALTER TABLE incidents ADD COLUMN related_users TEXT",
                "ALTER TABLE incidents ADD COLUMN confidence_score INTEGER DEFAULT 85",
                "ALTER TABLE incidents ADD COLUMN recommended_response VARCHAR(255)",
                "ALTER TABLE threat_indicators ADD COLUMN feed_name VARCHAR(128)",
                "ALTER TABLE threat_indicators ADD COLUMN is_active BOOLEAN DEFAULT 1",
                "ALTER TABLE threat_indicators ADD COLUMN ioc_hash VARCHAR(64)",
                "ALTER TABLE threat_indicators ADD COLUMN matched_count INTEGER DEFAULT 0",
                "ALTER TABLE threat_indicators ADD COLUMN auto_correlated BOOLEAN DEFAULT 0",
                "ALTER TABLE endpoints ADD COLUMN device_id VARCHAR(255)",
                "ALTER TABLE endpoints ADD COLUMN agent_auth_token_hash VARCHAR(64)",
                "ALTER TABLE endpoints ADD COLUMN is_revoked BOOLEAN DEFAULT 0",
                "ALTER TABLE endpoints ADD COLUMN cpu_percent FLOAT DEFAULT 0.0",
                "ALTER TABLE endpoints ADD COLUMN memory_percent FLOAT DEFAULT 0.0",
                "ALTER TABLE endpoints ADD COLUMN memory_mb FLOAT DEFAULT 0.0",
            ]:
                try:
                    await conn.execute(text(col_sql))
                except Exception:
                    pass


async def check_db_health() -> Dict[str, Any]:
    """
    Performs a real database query to measure connection latency, dialect,
    and pool statistics for infrastructure health monitoring.
    """
    start = time.perf_counter()
    status = "HEALTHY"
    error = None
    latency_ms = 0.0

    try:
        async with AsyncSessionLocal() as session:
            await session.execute(text("SELECT 1"))
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
    except Exception as e:
        status = "UNHEALTHY"
        error = str(e)
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        logger.error(f"Database health check failed: {e}")

    # Inspect connection pool if supported by dialect
    pool_info: Dict[str, Any] = {
        "dialect": engine.dialect.name,
        "driver": engine.dialect.driver,
        "is_async": True,
    }

    try:
        raw_pool = engine.pool
        pool_info.update({
            "pool_size": getattr(raw_pool, "size", lambda: None)(),
            "checked_in": getattr(raw_pool, "checkedin", lambda: None)(),
            "checked_out": getattr(raw_pool, "checkedout", lambda: None)(),
            "overflow": getattr(raw_pool, "overflow", lambda: None)(),
        })
    except Exception:
        pass

    return {
        "status": status,
        "latency_ms": latency_ms,
        "pool": pool_info,
        "error": error,
    }
