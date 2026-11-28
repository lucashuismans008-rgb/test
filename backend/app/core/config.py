from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import List, Optional
import os
import urllib.parse


def build_postgres_url_safe(
    user: str,
    password: str,
    host: str,
    port: int,
    db: str,
    driver: str = "postgresql+asyncpg"
) -> str:
    """Safely encodes username and password containing special characters for database URLs."""
    encoded_user = urllib.parse.quote_plus(user)
    encoded_pass = urllib.parse.quote_plus(password)
    return f"{driver}://{encoded_user}:{encoded_pass}@{host}:{port}/{db}"


class Settings(BaseSettings):
    PROJECT_NAME: str = "CyberGuard Enterprise"
    API_V1_STR: str = "/api/v1"
    ENVIRONMENT: str = os.getenv("ENVIRONMENT", "development")  # development, staging, production
    SECRET_KEY: str = os.getenv("SECRET_KEY", "cyberguard-enterprise-super-secure-production-secret-key-32chars")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24  # 24 hours
    ALGORITHM: str = "HS256"

    # Database Settings
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL",
        f"sqlite+aiosqlite:///{os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..', 'cyberguard.db')).replace(chr(92), '/')}"
    )
    DB_POOL_SIZE: int = int(os.getenv("DB_POOL_SIZE", "20"))
    DB_MAX_OVERFLOW: int = int(os.getenv("DB_MAX_OVERFLOW", "10"))
    DB_POOL_RECYCLE: int = int(os.getenv("DB_POOL_RECYCLE", "1800"))
    DB_POOL_PRE_PING: bool = os.getenv("DB_POOL_PRE_PING", "true").lower() == "true"
    DB_POOL_TIMEOUT: int = int(os.getenv("DB_POOL_TIMEOUT", "30"))

    # Redis & Cache Settings
    REDIS_URL: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    REDIS_MAX_CONNECTIONS: int = int(os.getenv("REDIS_MAX_CONNECTIONS", "20"))
    REDIS_SOCKET_TIMEOUT: float = float(os.getenv("REDIS_SOCKET_TIMEOUT", "2.0"))
    CACHE_DEFAULT_TTL: int = int(os.getenv("CACHE_DEFAULT_TTL", "300"))  # 5 minutes

    # CORS — production-first; localhost only in non-production
    BACKEND_CORS_ORIGINS: List[str] = [
        "https://cyberguardd-iota.vercel.app",
        "https://cyberguardd-7jkpapkst-bjornjojo5-6954s-projects.vercel.app",
        *([
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        ] if os.getenv("ENVIRONMENT", "development") != "production" else []),
        *[origin.strip() for origin in os.getenv("CORS_ORIGINS", "").split(",") if origin.strip()]
    ]

    # SSRF Protection: Allow scanning local testbed only when explicitly set
    ALLOW_PRIVATE_IP_SCANS: bool = os.getenv("ALLOW_PRIVATE_IP_SCANS", "false").lower() == "true"

    # Threat Intel API Keys (optional integration fallback)
    ABUSEIPDB_API_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "")
    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "")

    # AI Provider: "heuristic" (zero-dependency built-in SOC AI engine) or "openai" or "gemini"
    AI_PROVIDER: str = os.getenv("AI_PROVIDER", "heuristic")
    AI_API_KEY: str = os.getenv("AI_API_KEY", "")

    # Directories
    BASE_DIR: str = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    REPORTS_DIR: str = os.path.join(BASE_DIR, "storage", "reports")
    UPLOADS_DIR: str = os.path.join(BASE_DIR, "storage", "uploads")
    BACKUP_DIR: str = os.getenv("BACKUP_DIR", os.path.join(BASE_DIR, "storage", "backups"))
    BACKUP_RETENTION_DAYS: int = int(os.getenv("BACKUP_RETENTION_DAYS", "14"))
    BACKUP_ENCRYPTION_ENABLED: bool = os.getenv("BACKUP_ENCRYPTION_ENABLED", "false").lower() == "true"
    EXTERNAL_BACKUP_DIR: Optional[str] = os.getenv("EXTERNAL_BACKUP_DIR", None)

    # Setup / Installation
    SETUP_COMPLETE: bool = os.getenv("SETUP_COMPLETE", "true").lower() == "true"
    FORCE_ADMIN_PASSWORD_CHANGE: bool = os.getenv("FORCE_ADMIN_PASSWORD_CHANGE", "true").lower() == "true"

    model_config = SettingsConfigDict(case_sensitive=True, env_file=".env", extra="ignore")


settings = Settings()
os.makedirs(settings.REPORTS_DIR, exist_ok=True)
os.makedirs(settings.UPLOADS_DIR, exist_ok=True)
os.makedirs(settings.BACKUP_DIR, exist_ok=True)
