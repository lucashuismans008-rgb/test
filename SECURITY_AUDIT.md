# CyberGuard Security Audit & Vulnerability Assessment

## Overview

A comprehensive offensive and defensive security review of the CyberGuard SOC Platform was performed to validate enterprise compliance, data isolation, role-based access control, cryptographic integrity, and supply chain security.

---

## 1. Threat Modeling & Attack Surface Review

### 1.1 Authentication & Session Architecture
- **Algorithm:** Argon2id via `passlib` for password hashing.
- **Session Tokens:** Stateless JWT tokens signed with HS256.
- **Token Claims:** `sub` (user email), `jti` (unique UUID4), `iat` (issued-at timestamp), `exp` (expiration), `tv` (token version), `role` (assigned RBAC role).
- **MFA:** Optional RFC 6238 TOTP (Time-Based One-Time Password) using Base32 secrets and QR code provisioning.
- **Brute Force Protection:** In-memory sliding-window rate limiting on `/api/v1/auth/login` (30 requests/minute per client IP) returning HTTP 429.

### 1.2 Tenant Isolation & Multi-Tenancy
- **Database Schema:** Every persistent entity (`Asset`, `Endpoint`, `Incident`, `ThreatIndicator`, `PlaybookExecution`, `AuditLog`, `ScheduledJob`, `AgentCommand`) enforces a mandatory `organization_id` foreign key.
- **Query Scoping:** Every database query in API routers includes an explicit `where(Entity.organization_id == current_user.organization_id)` filter.
- **Cross-Tenant Validation:** Tests explicitly verify that user tokens from Organization A receive HTTP 404 or HTTP 403 when attempting to access or modify resources owned by Organization B.

### 1.3 SSRF & Safe Scoping Defense
- **Target Validator (`validate_target_url`):**
  - Resolves target hostnames using `socket.getaddrinfo`.
  - Blocks all IPv4 and IPv6 loopback, link-local, private, documentation, carrier-grade NAT, and multicast addresses.
  - Specifically blocks AWS/GCP/Azure link-local metadata IP (`169.254.169.254`) and hostname suffixes (`.internal`, `.local`, `.onion`).
  - Evaluates *all* resolved IP addresses for multi-homed domain names, defeating DNS rebinding bypass attempts.
  - Enforces permitted URI schemes (`http://`, `https://`), blocking `file://`, `gopher://`, `dict://`, and `ftp://`.

### 1.4 Windows Agent Security Architecture
- **Registration:** Requires organization-scoped registration token.
- **Command Dispatch:** Authenticated using HMAC-SHA256 signatures with nonces and temporal expiration.
- **Command Replay Prevention:** Agent maintains an in-memory sliding window deque of 500 recently observed nonces.
- **Defensive Scope:** No keylogging, no screen recording, no credential dumping, no stealth surveillance. All agent actions are visible, logged to `cyberguard_agent.log`, and reversible.

---

## 2. Cryptographic Secret Management

- **API Keys & Webhooks:** Encrypted at rest in database using AES-128 (Fernet) symmetric encryption via `app.core.crypto`.
- **Display Masking:** Frontend responses mask sensitive API keys showing only the first 4 and last 4 characters.
- **Production Key Warnings:** Server initialization logs a high-priority warning if `SECRET_KEY` remains set to the default development value.

---

## 3. Compliance & Audit Logging

Every critical security action generates an immutable `AuditLog` entry in the database:
- `USER_LOGIN`
- `INTEGRATION_CONFIGURED`
- `ENDPOINT_ISOLATION_TOGGLED`
- `AGENT_COMMAND_ISSUED`
- `SOAR_EXECUTION_APPROVED`
- `SOAR_EXECUTION_REJECTED`
- `SOAR_EXECUTION_ROLLED_BACK`
- `SCHEDULER_JOB_TRIGGERED`
