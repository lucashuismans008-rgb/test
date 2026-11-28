from fastapi import FastAPI, Request, Response, status
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
import asyncio
import time
import logging
from collections import defaultdict

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.api.v1.router import api_router
from app.core.init_data import seed_initial_data
from app.core.validate_config import validate_production_configuration
from app.services.scheduler import start_background_scheduler, stop_background_scheduler

logger = logging.getLogger("CyberGuard")

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Audit configuration
    audit = validate_production_configuration()
    if not audit["is_compliant"]:
        logger.warning(f"Configuration Compliance Warnings: {len(audit['critical_findings'])} issue(s) detected.")

    # Initialize database schemas and baseline seeds
    from app.core.database import init_db
    try:
        await init_db()
        await seed_initial_data()
        logger.info("Database schemas and seed data initialized successfully.")
    except Exception as e:
        logger.exception("CRITICAL: Failed to initialize database schemas during startup: %s", e)

    scheduler_task = asyncio.create_task(start_background_scheduler(AsyncSessionLocal))
    try:
        yield
    finally:
        stop_background_scheduler()
        scheduler_task.cancel()
        try:
            await scheduler_task
        except asyncio.CancelledError:
            pass

app = FastAPI(
    title=settings.PROJECT_NAME,
    version="1.0.0",
    description="CyberGuard Enterprise Cybersecurity Platform - SOC, Scanners, Endpoint & Threat Detection",
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    lifespan=lifespan
)

# In-Memory Rate Limiting Tracker
client_request_counts = defaultdict(list)
RATE_LIMIT_GLOBAL = 250   # requests per minute per IP
RATE_LIMIT_AUTH = 30     # requests per minute per IP on /auth/login

@app.middleware("http")
async def security_and_rate_limit_middleware(request: Request, call_next):
    client_ip = request.client.host if request.client else "127.0.0.1"
    now = time.time()
    path = request.url.path

    # Clean old timestamps (> 60 seconds)
    client_request_counts[client_ip] = [
        ts for ts in client_request_counts[client_ip] if now - ts < 60
    ]

    limit = RATE_LIMIT_AUTH if "/auth/login" in path else RATE_LIMIT_GLOBAL
    if len(client_request_counts[client_ip]) >= limit:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"detail": "Rate limit exceeded. Too many requests. Please wait before retrying."},
            headers={"Retry-After": "60"}
        )

    client_request_counts[client_ip].append(now)

    # Process Request
    try:
        response: Response = await call_next(request)
    except Exception as exc:
        logger.error(f"Unhandled server error on {path}: {exc}", exc_info=True)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": f"An internal server error occurred: {str(exc)}", "error_type": type(exc).__name__}
        )

    # Inject Security Hardening Headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

    return response

# CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.BACKEND_CORS_ORIGINS,
    allow_origin_regex=r"^https://.*\.vercel\.app$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router, prefix=settings.API_V1_STR)

@app.get("/health")
async def health_check():
    db_status = "UNKNOWN"
    try:
        from app.core.database import AsyncSessionLocal
        from sqlalchemy import text
        async with AsyncSessionLocal() as session:
            await session.execute(text("SELECT 1"))
        db_status = "CONNECTED"
    except Exception as e:
        db_status = f"ERROR: {str(e)[:120]}"

    return {
        "status": "healthy" if db_status == "CONNECTED" else "degraded",
        "database": db_status,
        "service": settings.PROJECT_NAME,
        "mode": "Enterprise SOC",
        "build": "500-diag-v2-naive-utc",
        "security_features": ["Argon2", "SSRF Protected", "Rate Limited", "Tenant Isolated"]
    }
