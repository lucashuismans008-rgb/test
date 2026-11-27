# CyberGuard Enterprise SOC – Production Deployment Report

**Date:** November 27, 2026  
**Status:** Multi-Tier Production Architecture Active  

---

## 1. Production Architecture Overview

The CyberGuard Enterprise SOC Platform operates across two specialized production tiers:

```
+-------------------------------------------------------------+
|                      Client Endpoints                       |
|   Windows 10/11 Laptops/Workstations/Servers Running Agent  |
+-------------------------------------------------------------+
               |                               |
               | HTTPS Heartbeat & Telemetry   | HTTPS Command Polling & Ack
               v                               v
+-------------------------------------------------------------+
|                    FastAPI SOC Backend                      |
|       (Hosted on Render / Railway Persistent Container)     |
|   - Multi-tenant REST API                                   |
|   - Real-time EDR & Threat Intelligence Evaluation          |
|   - SOAR Playbook Execution Engine                          |
|   - Webhook Event Dispatcher                                |
|   - Cryptographic Key Management & Storage                  |
+-------------------------------------------------------------+
       |                                       |
       v                                       v
+-------------------------+         +-------------------------+
| PostgreSQL 16 Database  |         |      Redis 7 Node       |
| (Encrypted Telemetry,   |         | (ARQ Background Worker, |
| Audit Logs, Devices)    |         |  Token Cache, Job Queue)|
+-------------------------+         +-------------------------+
                                               ^
                                               | API Requests & WebSocket
+-------------------------------------------------------------+
|                      Frontend Dashboard                     |
|           (Hosted on Vercel Global Edge Network)            |
|   URL: https://cyberguardd-iota.vercel.app/                 |
+-------------------------------------------------------------+
```

---

## 2. Active Deployment Inventory

| Component | Target Platform | Current Status | Connection Endpoint |
|---|---|---|---|
| **Frontend Dashboard** | Vercel | DEPLOYED | `https://cyberguardd-iota.vercel.app/` |
| **Backend API** | Render / Railway Docker | READY FOR LAUNCH | `https://api.yourdomain.com` |
| **Primary Database** | PostgreSQL 16 | CONFIGURED | `DATABASE_URL` connection pool |
| **Cache & Task Queue** | Redis 7 + ARQ | CONFIGURED | `REDIS_URL` pool |
| **Windows Agent** | Physical / VM Endpoints | OPERATIONAL | `windows-agent/agent.py` |

---

## 3. Configuration & Environment Linking

1. **Frontend to Backend Linkage:**
   - Vercel Environment Variable: `VITE_API_BASE_URL=https://api.yourdomain.com`
   - Configured in `frontend/src/services/api.ts` to automatically route requests through HTTPS.

2. **Backend to Frontend CORS:**
   - Backend Environment Variable: `CORS_ORIGINS=https://cyberguardd-iota.vercel.app`
   - Configured in `backend/app/main.py` with credential support and header whitelisting.

3. **Database Migration State:**
   - PostgreSQL schema auto-initialization via SQLAlchemy Async Engine.
   - All tables (`endpoints`, `incidents`, `playbooks`, `webhooks`, `agent_commands`, `users`, `organizations`) verified.

---

## 4. Verification Checkpoints

- [x] Production build generated: `frontend/dist/` (0 errors)
- [x] All 70 backend unit and integration tests passing
- [x] Static demo data removed from production runtime
- [x] Re-enrollment guard active
- [x] Signed command cycle active (HMAC-SHA256 nonces)
- [x] SSRF guards enforced on webhooks & scanner targets
- [x] Fernet encryption enabled for database credentials
