# CyberGuard Enterprise Deployment & Production Guide

## Overview

This guide details the deployment of CyberGuard Enterprise SOC in production environments using Docker Compose, PostgreSQL, Redis, and reverse proxies with TLS termination.

---

## 1. Architecture Components

```
                          [Internet / Endpoints]
                                    │
                                    ▼
                         [Nginx / Reverse Proxy]
                           (TLS 1.3 Termination)
                                    │
                 ┌──────────────────┴──────────────────┐
                 ▼                                     ▼
        [Frontend Dashboard]                  [Backend API Service]
        (React + Vite SPA)                     (FastAPI + Uvicorn)
                                                       │
                           ┌───────────────────────────┼───────────────────────────┐
                           ▼                           ▼                           ▼
                  [PostgreSQL 16]                 [Redis 7]                 [ARQ Background Workers]
                 (Relational DB)              (Cache & Queue)              (Recurring Security Tasks)
```

---

## 2. Production Environment Configuration

Create a production `.env` file in the project root:

```ini
# Application Secrets (Must be changed in production!)
SECRET_KEY=generate-a-strong-random-64-character-hex-string-for-production
ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=1440

# Database Configuration
DATABASE_URL=postgresql+asyncpg://cyberguard_user:SecureDbPassword2026!#@postgres:5432/cyberguard_db

# Redis & Background Tasks
REDIS_URL=redis://redis:6379/0

# Network & SSRF Guard
ALLOW_PRIVATE_IP_SCANS=false

# Threat Intelligence APIs (Optional)
ABUSEIPDB_API_KEY=your_abuseipdb_key
VIRUSTOTAL_API_KEY=your_virustotal_key

# AI Assistant Provider (heuristic | openai | gemini)
AI_PROVIDER=heuristic
AI_API_KEY=
```

---

## 3. Docker Compose Deployment

Start the full platform stack:

```bash
docker compose up -d --build
```

Verify service health:
```bash
docker compose ps
docker compose logs -f backend
```

---

## 4. Database Migrations & Seeding

When starting fresh in production, the initialization sequence automatically sets up baseline administrative credentials and default organization profiles:

- **Initial Owner Account:** `admin@cyberguard.io` / `CyberGuard2026!#`
- **Initial Analyst Account:** `analyst@cyberguard.io` / `Analyst2026!#`

> [!IMPORTANT]
> Immediately change default passwords, rotate the organization registration token, and configure TOTP MFA upon initial deployment.

---

## 5. Security Checklist Before Going Live

- [ ] Unique `SECRET_KEY` set (minimum 32 characters, random).
- [ ] PostgreSQL production passwords set and not committed to source control.
- [ ] TLS 1.3 certificate configured on reverse proxy.
- [ ] Firewall limits backend port 8000 and database port 5432 from public exposure.
- [ ] SSRF `ALLOW_PRIVATE_IP_SCANS` set to `false`.
- [ ] Windows Agents installed on target endpoints with correct `backend_url` and registration token.
- [ ] Regular backup schedule established for PostgreSQL database.
