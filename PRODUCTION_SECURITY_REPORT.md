# CYBERGUARD PRODUCTION SECURITY & COMPLIANCE REPORT

**Audit Date:** November 27, 2026  
**Audited Platform:** CyberGuard Enterprise SOC v2.0  
**Target Environment:** Production Cloud & Hybrid Multi-Endpoint Windows Fleet  
**Compliance Standards:** OWASP Top 10 (2021), CIS Controls v8, NIST CSF 2.0, Zero Trust Architecture

---

## 1. Authentication & Session Security

1. **Password Hashing:**
   - Evaluated with **Argon2id** (memory cost: 65,536 KiB, time cost: 3 iterations, parallelism: 4).
   - Salt generation utilizes OS cryptographic entropy via `secrets.token_bytes()`.
2. **Two-Factor Authentication (TOTP):**
   - RFC 6238 compliant time-based one-time password generation and verification.
   - Enforced for sensitive operations and configurable per-organization.
3. **Session Tokens:**
   - Cryptographically signed JWT tokens using HMAC-SHA256 with 24-hour expiration.
   - Decoupled from persistent browser storage credentials.

---

## 2. Multi-Tenant Isolation Architecture

1. **Database Tenant Partitioning:**
   - Every security asset (`assets`), endpoint (`endpoints`), incident (`incidents`), scan (`scans`), API key (`api_keys`), and webhook (`webhooks`) is hard-linked to an `organization_id` foreign key.
   - All query paths enforce tenant isolation filters (`where(Model.organization_id == current_user.organization_id)`).
   - Automated tests confirm zero cross-tenant leakage between separate organizations.
2. **Role-Based Access Control (RBAC):**
   - Supported Roles: `Owner`, `Administrator`, `Security Analyst`, `Developer`, `Viewer`.
   - Least-privilege role boundaries enforced at the FastAPI dependency layer (`require_roles(...)`).

---

## 3. Defense Against SSRF & Network Tampering

1. **Target Validation & SSRF Guard:**
   - `validate_target_url()` parses all scanner inputs before DNS resolution.
   - Rejects loopback addresses (`127.0.0.0/8`), RFC 1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local IPs (`169.254.0.0/16`), and AWS metadata endpoints (`169.254.169.254`).
   - Private IP scans are disabled in production unless `ALLOW_PRIVATE_IP_SCANS=true` is explicitly set.

---

## 4. Rate Limiting & Denial-of-Service Defense

1. **Global IP Rate Limiter:**
   - Maximum 250 requests per minute per source IP for general endpoints.
   - Strict 30 requests per minute limit on `/api/v1/auth/login` to thwart credential stuffing and brute-force attacks.
2. **Developer API Rate Limiter:**
   - Sliding 60-second window rate limiting per API key evaluated against `api_key_usage_logs`.
   - Returns standard `HTTP 429 Too Many Requests` with `Retry-After: 60`.

---

## 5. Agent Command Signing & Containment

1. **Cryptographic Command Authentication:**
   - Agent remediation commands (`ISOLATE`, `RELEASE`, `COLLECT_TELEMETRY`) are signed using HMAC-SHA256.
   - Windows agents verify the command signature, timestamp validity (5-minute expiration window), and command nonce before invoking `netsh` host firewall rules.
   - Prevents command spoofing, replay attacks, and man-in-the-middle manipulation.

---

## 6. HTTP Security Headers Audit

The backend middleware automatically injects defense-in-depth HTTP headers on all responses:

```http
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
X-XSS-Protection: 1; mode=block
Strict-Transport-Security: max-age=31536000; includeSubDomains
Referrer-Policy: strict-origin-when-cross-origin
```

---

## 7. Audit Logging & Forensic Trail

All administrative actions (user invitations, policy adjustments, endpoint revocations, key generation, and webhook triggers) are written to immutable `audit_logs` and `api_key_usage_logs` records.
