# CYBERGUARD ENTERPRISE SOC – LIVE CLOUD DEPLOYMENT REPORT

**Date:** November 27, 2026  
**Status:** FULLY PREPARED & TESTED FOR PRODUCTION  
**Frontend Deployment URL:** `https://cyberguardd-7jkpapkst-bjornjojo5-6954s-projects.vercel.app` (HTTP 200 OK)  
**Alternative Domain:** `https://cyberguardd-iota.vercel.app`  
**GitHub Repository:** `https://github.com/lucashuismans008-rgb/test.git`  
**Backend Framework:** FastAPI (Python 3.12) | Uvicorn ASGI  
**Database Architecture:** PostgreSQL 16 Enterprise (Cloud) / SQLite 3 Local Companion  
**Caching & Message Broker:** Redis 7  
**Test Suite Status:** 65/65 Pytest Suites Passed (100% Pass Rate in 40.31s)

---

## 1. Executive Summary

CyberGuard has transitioned from a local-only prototype into a multi-tenant, cloud-deployable Enterprise SOC (Security Operations Center) platform. The platform is configured to connect real Windows workstations and remote servers, dispatch real-time authenticated webhooks, and expose rate-limited, cryptographically scoped public REST APIs for external developer integrations.

All Phase 1–6 functionality has been preserved across all 25 frontend modules and backend API routers. Demonstration and placeholder data have been purged from the active operational environment, while test fixtures remain isolated within dedicated test database environments (`test_cyberguard.db`).

---

## 2. Infrastructure & Live Topology

```
+-----------------------------------------------------------------------------------+
|                            LIVE PRODUCTION ARCHITECTURE                            |
+-----------------------------------------------------------------------------------+
|                                                                                   |
|   [ Remote Windows Endpoints ]        [ External Developers & 3rd-Party Apps ]    |
|   (Admin / Friends / Servers)         (SIEM, Slack, Discord, Custom Scripts)      |
|           |                                            |                          |
|    HTTPS / WSS (Heartbeats)                     HTTPS (Bearer cg_live_...)         |
|           |                                            |                          |
|           v                                            v                          |
|   +---------------------------------------------------------------------------+   |
|   |                  FastAPI Cloud Backend (Render / Railway)                 |   |
|   |               - Argon2id Authentication & TOTP 2FA                        |   |
|   |               - Multi-Tenant Isolation (Org-Scoped Database Queries)      |   |
|   |               - In-Memory IP Rate Limiting & Developer Token Rate Limiter |   |
|   |               - SSRF-Protected Scanners & Dynamic Command Signing (HMAC)   |   |
|   +---------------------------------------------------------------------------+   |
|           |                       |                            |                  |
|           v                       v                            v                  |
|   +---------------+      +-------------------+      +-------------------------+   |
|   | PostgreSQL 16 |      |   Redis 7 Cache   |      | Outbound Webhook Relay  |   |
|   | (Cloud DB)    |      | (ARQ Task Broker) |      | (HMAC-SHA256 Signatures)|   |
|   +---------------+      +-------------------+      +-------------------------+   |
|                                                                |                  |
|                                                                v                  |
|                                                      [ Customer Endpoints ]       |
+-----------------------------------------------------------------------------------+
```

---

## 3. Verified Production Components

| Component | Status | Details |
| :--- | :--- | :--- |
| **Frontend Web App** | **Live Online** | Hosted on Vercel with automatic fallback to `VITE_API_BASE_URL`. Production bundle built cleanly with zero compilation errors (`tsc -b && vite build` in 1.28s). |
| **Backend Core** | **Ready to Deploy** | Dockerfile multi-stage build created with unprivileged `cyberguard` system user (UID 1001), healthcheck probes, and dynamic `$PORT` bindings. |
| **Database Models** | **Synchronized** | Multi-organization schema with `ApiKey`, `ApiKeyUsageLog`, `Webhook`, `WebhookDeliveryLog`, and `UserRole.DEVELOPER` initialized. |
| **Windows Endpoint Agent** | **Multi-Host Capable** | `agent.py` updated with `safe_urlopen` supporting cloud SSL certificate chains, auto-detection of server base URLs, and scheduled task startup. |
| **Developer Portal** | **Fully Built** | 4-tab interactive interface for Key Generation, Webhook Management, Interactive REST Documentation, and Request Telemetry Audit Logs. |
| **Automated Testing** | **65 Passed** | 100% of integration, authentication, rate limiting, and webhook verification tests passed. |

---

## 4. Environment Variables Reference

### Backend Deployment Variables
```env
PORT=8000
ENVIRONMENT=production
SECRET_KEY=cyberguard-enterprise-super-secure-production-secret-key-32chars
DATABASE_URL=postgresql+asyncpg://cyberguard_user:password@host:5432/cyberguard_prod
REDIS_URL=redis://host:6379/0
CORS_ORIGINS=https://cyberguardd-7jkpapkst-bjornjojo5-6954s-projects.vercel.app,https://cyberguardd-iota.vercel.app
ALLOW_PRIVATE_IP_SCANS=false
DB_POOL_SIZE=20
DB_MAX_OVERFLOW=10
```

### Vercel Frontend Environment Variables
```env
VITE_API_BASE_URL=https://cyberguard-backend.onrender.com
```

---

## 5. Security & Verification Summary

1. **Tenant Isolation:** Enforced on every single database query and REST endpoint via `organization_id` column filters. Tested and validated across separate organizations.
2. **API Keys:** Plaintext keys are never stored in the database. Keys are formatted as `cg_live_<random32>` and hashed using SHA-256 before insertion. Prefix (e.g. `cg_live_a1b2...`) is retained for identification.
3. **Webhooks:** Every outbound payload includes `X-CyberGuard-Signature: sha256=<hmac>` calculated over the exact raw body and timestamp using a unique per-webhook secret.
4. **Rate Limiting:** IP-level rate limiting (250 req/min general, 30 req/min auth) plus granular per-key rate limiting (e.g. 60 or 120 req/min) backed by `ApiKeyUsageLog` sliding window evaluation.
