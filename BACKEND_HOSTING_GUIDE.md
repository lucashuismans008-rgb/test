# CyberGuard Enterprise SOC – Persistent Cloud Backend Hosting Guide

This guide details deploying the persistent CyberGuard FastAPI backend to **Render** or **Railway**.

---

## 1. Hosting Architecture Requirements

- **Runtime:** Python 3.12+ (or Docker multi-stage container)
- **Database:** PostgreSQL 16 (persistent storage, connection pooling enabled)
- **Caching & Workers:** Redis 7 (persistent volume or cloud-managed Redis)
- **Networking:** Public HTTPS endpoint with automated TLS certificate management

---

## 2. Option A: Deploying on Render (Recommended)

CyberGuard includes a native `render.yaml` blueprint at the repository root.

### Steps:
1. Push your repository to GitHub.
2. Sign in to [Render Dashboard](https://dashboard.render.com/).
3. Click **Blueprints** -> **New Blueprint Instance**.
4. Select your CyberGuard GitHub repository.
5. Render will detect `render.yaml` and provision:
   - **`cyberguard-api`** (FastAPI Web Service)
   - **`cyberguard-worker`** (ARQ Background Worker Service)
   - **`cyberguard-postgres`** (PostgreSQL 16 Managed Database)
   - **`cyberguard-redis`** (Redis 7 In-Memory Cache)
6. Configure the following environment variables in the Render Dashboard:
   ```
   SECRET_KEY=generate-64-character-random-hex
   CYBERGUARD_ENCRYPTION_KEY=generate-32-byte-fernet-key
   CORS_ORIGINS=https://cyberguardd-iota.vercel.app
   ENVIRONMENT=production
   INITIAL_ADMIN_EMAIL=admin@yourcompany.com
   INITIAL_ADMIN_PASSWORD=YourSecurePassword123!
   AI_PROVIDER=gemini
   AI_API_KEY=your-gemini-api-key
   ```
7. Click **Deploy**. Render will build the container and provide your public API URL (e.g., `https://cyberguard-api.onrender.com`).

---

## 3. Option B: Deploying on Railway

CyberGuard includes a native `railway.json` configuration file.

### Steps:
1. Sign in to [Railway](https://railway.app/).
2. Click **New Project** -> **Deploy from GitHub Repo**.
3. Add a **PostgreSQL** database service and a **Redis** service from the Railway templates.
4. Link the database and Redis variables to the backend service:
   - `DATABASE_URL` -> `${{Postgres.DATABASE_URL}}`
   - `REDIS_URL` -> `${{Redis.REDIS_URL}}`
5. Set environment variables (`SECRET_KEY`, `CYBERGUARD_ENCRYPTION_KEY`, `CORS_ORIGINS`, `ENVIRONMENT`).
6. Click **Generate Domain** on the backend service to obtain your public HTTPS URL.

---

## 4. Verification Check

Once deployed, verify backend health:
```bash
curl -I https://your-backend.onrender.com/health
```
Expected response:
```http
HTTP/2 200 OK
content-type: application/json

{"status":"healthy","database":"connected","redis":"connected"}
```
