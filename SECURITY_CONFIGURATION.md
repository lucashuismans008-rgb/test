# CyberGuard Security Configuration & Compliance Guide

## Overview

This guide details the security configurations, cryptographic parameters, role-based access control (RBAC), and authentication requirements enforced across the CyberGuard Enterprise platform.

---

## 1. Authentication, Sessions & Credentials

### Password Requirements
- Minimum length: 10 characters.
- Must contain at least one uppercase letter, one lowercase letter, and one number.
- Hashing algorithm: Argon2id (memory-hard, resistant to GPU cracking).

### JWT Tokens
- Signature algorithm: `HS256` with high-entropy 256-bit secret key.
- Claims enforced:
  - `sub`: User ID
  - `jti`: Unique UUID4 token identifier (enables revocation)
  - `iat`: Timestamp token was issued
  - `exp`: Expiration timestamp (default 24 hours)
  - `tv`: Token version integer for global session invalidation
  - `role`: Role string for client-side routing and RBAC checks

### TOTP Multi-Factor Authentication (MFA)
- Implements RFC 6238 TOTP with SHA-1 and 30-second time steps.
- Setup via QR code provisioning URI (`otpauth://totp/CyberGuard:...`).
- 1-step window tolerance for clock drift.

---

## 2. Server-Side Request Forgery (SSRF) Guard

All active scans, website assessments, and URL validations are governed by `validate_target_url()` in `app.core.security`:
- **Private & Link-Local IP Filtering:** Blocks all RFC 1918 private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`), carrier-grade NAT (`100.64.0.0/10`), documentation subnets, and cloud metadata (`169.254.169.254`).
- **Domain Suffix Filtering:** Rejects `.internal`, `.local`, and `.onion` hostnames by string pattern.
- **Multi-Record DNS Rebinding Defense:** Queries DNS records using `socket.getaddrinfo()` and validates *every* resolved IP address. If any address is private or restricted, the entire target is rejected.
- **Allowed Schemes:** Strictly allows `http://` and `https://`. Blocks `file://`, `ftp://`, `gopher://`, etc.

---

## 3. Cryptographic Storage of Secrets

All external API keys (AbuseIPDB, VirusTotal, SIEM forwarders) and webhooks are encrypted at rest using AES-128 Fernet encryption (`app.core.crypto`):
- `encrypt_secret(plaintext)` produces a base64-encoded encrypted token.
- `decrypt_secret(ciphertext)` decrypts the token on demand when making live external API calls.
- `mask_secret(secret)` masks keys in API responses, showing only the first 4 and last 4 characters.

---

## 4. Role-Based Access Control (RBAC) Matrix

| Endpoint / Capability | Owner | Administrator | Security Analyst | Read-only Viewer |
|:---|:---:|:---:|:---:|:---:|
| View Dashboard & Incidents | Yes | Yes | Yes | Yes |
| Run Active Scans & Threat Hunts | Yes | Yes | Yes | No |
| Approve SOAR Containment Playbooks | Yes | Yes | No | No |
| Issue Signed Agent Commands (Isolate/Release) | Yes | Yes | No | No |
| Manage Organization Users & Tokens | Yes | Yes | No | No |
| Create & Verify Database Backups | Yes | Yes | No | No |
| Restore Database from Backup | Yes | No | No | No |
| System Configuration & Setup | Yes | No | No | No |
