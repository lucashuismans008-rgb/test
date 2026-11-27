# CyberGuard Enterprise SOC – Master Environment Variables Reference

All configurable parameters for the CyberGuard Platform backend and frontend services.

---

## 1. Core Platform Security

| Variable | Type | Default | Description |
|---|---|---|---|
| `SECRET_KEY` | String (64 chars) | *None (Required)* | Cryptographic HMAC secret for signing JWT access tokens. Must be high entropy in production. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Integer | `1440` (24h) | JWT access token validity period. |
| `CYBERGUARD_ENCRYPTION_KEY` | Base64 String (32 bytes) | *None (Required)* | AES-256 Fernet symmetric encryption key for database secrets, TOTP seeds, and backups. |
| `ENVIRONMENT` | String | `"production"` | Operational mode: `"development"`, `"staging"`, or `"production"`. |
| `CORS_ORIGINS` | Comma-delimited URLs | *Empty* | Authorized web origins allowed to connect via browser cross-origin requests. |

---

## 2. Initial Administrator Provisioning

| Variable | Type | Default | Description |
|---|---|---|---|
| `INITIAL_ADMIN_EMAIL` | String (Email) | `admin@cyberguard.io` | Seed administrator account email created on first boot if database is unseeded. |
| `INITIAL_ADMIN_PASSWORD` | String | *Auto-generated* | Strong initial password. If unset in production, a random 24-character key is logged once at CRITICAL priority. |
| `FORCE_ADMIN_PASSWORD_CHANGE` | Boolean | `true` | When true, forces seed administrator to change password on initial login. |

---

## 3. Database & Caching Engine

| Variable | Type | Default | Description |
|---|---|---|---|
| `DATABASE_URL` | String (URI) | `sqlite+aiosqlite:///./cyberguard.db` | Async SQLAlchemy database connection string (PostgreSQL or SQLite). |
| `REDIS_URL` | String (URI) | `redis://localhost:6379/0` | Redis 7 connection string for task queues and memory cache. |
| `DB_POOL_SIZE` | Integer | `20` | PostgreSQL async connection pool size. |
| `DB_MAX_OVERFLOW` | Integer | `10` | PostgreSQL connection pool burst capacity. |

---

## 4. AI Security Analyst Engine

| Variable | Type | Default | Description |
|---|---|---|---|
| `AI_PROVIDER` | String | `"heuristic"` | AI model provider: `"heuristic"`, `"gemini"`, or `"openai"`. |
| `AI_API_KEY` | String | *Empty* | API key for Gemini or OpenAI. If invalid or empty, falls back to heuristic engine. |

---

## 5. Threat Intelligence Integrations

| Variable | Type | Default | Description |
|---|---|---|---|
| `VIRUSTOTAL_API_KEY` | String | *Empty* | VirusTotal API v3 key for file hash and IP reputation scoring. |
| `ABUSEIPDB_API_KEY` | String | *Empty* | AbuseIPDB API key for IP blacklist verification. |

---

## 6. Frontend Environment Variables

| Variable | Environment | Default | Description |
|---|---|---|---|
| `VITE_API_BASE_URL` | Frontend (`.env`) | `http://localhost:8000` | Target backend API endpoint (e.g., `https://cyberguard-api.onrender.com`). |
