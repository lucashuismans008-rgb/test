# CyberGuard Enterprise Production Deployment Guide

## Overview

This guide details the deployment of the CyberGuard Enterprise SOC platform in high-availability, production-grade environments using Docker Compose, PostgreSQL 16, Redis 7, ARQ asynchronous background workers, and Nginx with TLS 1.3 reverse proxy termination.

---

## 1. Production Architecture Topology

```
                                  [Public Internet]
                                          │
                                          ▼ (Port 443 HTTPS / Port 80 Redirect)
                              ┌──────────────────────┐
                              │  Nginx Reverse Proxy │
                              │    (TLS 1.3 / HSTS)  │
                              └──────────┬───────────┘
                                         │  (cyberguard_internal bridge)
                   ┌─────────────────────┴─────────────────────┐
                   ▼                                           ▼
       ┌──────────────────────┐                    ┌──────────────────────┐
       │   Frontend Web App   │                    │  Backend API Service │
       │ (Nginx Alpine + SPA) │                    │  (FastAPI + Uvicorn) │
       └──────────────────────┘                    └──────────┬───────────┘
                                                              │
                     ┌────────────────────────┬───────────────┴───────────────┐
                     ▼                        ▼                               ▼
         ┌──────────────────────┐ ┌──────────────────────┐        ┌──────────────────────┐
         │    PostgreSQL 16     │ │       Redis 7        │        │   ARQ Task Worker    │
         │  (Connection Pool)   │ │   (Cache & Queue)    │        │  (Recurring Checks)  │
         │ (Internal Port 5432) │ │ (Internal Port 6379) │        │ (Auto-Scaling Pool)  │
         └──────────────────────┘ └──────────────────────┘        └──────────────────────┘
```

---

## 2. Infrastructure Hardening Checklist

- [x] **No Public Exposure of Databases:** PostgreSQL (port 5432) and Redis (port 6379) are attached solely to the internal Docker bridge network (`cyberguard_internal`) without host port bindings.
- [x] **TLS 1.3 and Modern Ciphers:** Nginx terminates HTTPS with modern cipher suites (`ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:...`) and enforces HTTP-to-HTTPS 301 redirection.
- [x] **Strict HTTP Security Headers:** Enforces HSTS (1 year with subdomains and preload), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, and Content Security Policy (`CSP`).
- [x] **Request Limiting & Rate Limiting:** Enforces `client_max_body_size 50M` and Nginx `limit_req_zone` rate-limiting (30 req/s, burst 50) on all `/api/` routes.
- [x] **Database Connection Pooling:** Configured with SQLAlchemy `pool_size=20`, `max_overflow=10`, `pool_recycle=1800`, and `pool_pre_ping=True`.
- [x] **Special Character URL Encoding:** Database URLs strictly encode credentials with `urllib.parse.quote_plus` to avoid syntax errors with complex passwords.
- [x] **Graceful Redis Degradation:** When Redis is restarted or temporarily unreachable, the backend degrades gracefully to an in-process LRU cache and asyncio task loop without downtime.

---

## 3. Step-by-Step Deployment Procedure

### Step 1: Clone Repository & Generate Secrets
```bash
git clone https://github.com/cyberguard/cyberguard-enterprise.git
cd cyberguard-enterprise

# Generate cryptographically strong random secrets and database passwords
python scripts/generate_secrets.py
```
This produces a hardened `.env` file containing 64-character hex secrets and random database passwords.

### Step 2: Generate TLS Certificates
For staging or internal environments:
```bash
python scripts/generate_ssl_certs.py
```
For production public domains, mount Let's Encrypt certificates into `nginx/certs/cyberguard.crt` and `nginx/certs/cyberguard.key`.

### Step 3: Launch Stack via Docker Compose
```bash
docker compose up -d --build
```

### Step 4: Verify Container Health
```bash
docker compose ps
```
All containers should display `healthy` status:
- `cyberguard-postgres` (healthy)
- `cyberguard-redis` (healthy)
- `cyberguard-backend` (healthy)
- `cyberguard-frontend` (running)
- `cyberguard-arq-worker` (running)
- `cyberguard-nginx` (healthy)

### Step 5: Verify Database Migrations
```bash
docker compose exec backend alembic upgrade head
```

---

## 4. Manual Configuration Items

The following items must be configured manually for specific enterprise environments:
1. **Domain DNS Records:** Point your domain's A / AAAA records to the Nginx host IP.
2. **Third-Party Threat Intel API Keys:** If desired, add your AbuseIPDB and VirusTotal API keys in the `.env` file or via the `/integrations` UI.
3. **SMTP / Webhook Relay:** Configure notification webhook URLs (Slack, MS Teams, PagerDuty) in `/integrations`.
