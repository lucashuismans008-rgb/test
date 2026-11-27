# CYBERGUARD – ENTERPRISE CYBERSECURITY PLATFORM

CyberGuard is an all-in-one professional cybersecurity platform combining website security audits, domain/DNS intelligence, threat intelligence feeds, defensive malware analysis, phishing detection, Windows endpoint protection (EDR companion agent), log correlation, incident response, and AI-assisted triage.

---

## Architecture Overview

- **Frontend**: React 19, TypeScript, Vite, Tailwind CSS v4, Lucide Icons, Recharts.
- **Backend**: Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2.0 Async, Argon2 password hashing, JWT session authentication, TOTP Multi-Factor Authentication.
- **Database & Storage**: PostgreSQL (with automatic zero-friction SQLite fallback for instant local execution), persistent file storage for reports and evidence.
- **Companion Agent**: Windows Protection Agent (`windows-agent/agent.py`) collecting Defender status, Firewall profiles, and process telemetry using native OS APIs and `psutil`.
- **Security Safeguards**: Strict SSRF prevention against RFC 1918 private subnets, link-local metadata (169.254.169.254), and loopback addresses.

---

## 19 Core Navigation Modules

1. **Overview Dashboard**: Real-time security posture score, KPI cards, threat trends (AreaChart), severity distribution (PieChart), and active incident triage table.
2. **Security Center**: CIS/NIST defense baseline matrix covering IAM, endpoints, edge exposure, and threat feeds.
3. **Website Security Scanner**: Safe non-destructive auditing of TLS/SSL certificates, HTTP security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options), cookies, and server banners.
4. **IP Intelligence**: Public/private classification, reverse DNS (PTR), ASN/ISP, country geolocation, and threat reputation.
5. **Domain & DNS Intelligence**: Full DNS resolution (A, AAAA, MX, NS, TXT, SOA), SPF policy validation (`v=spf1`, `+all` warnings), and DMARC enforcement (`p=reject`/`p=quarantine`).
6. **SSL & Certificate Monitor**: Live TLS handshake verification, cipher suite inspection, validity window, and Subject Alternative Names (SANs).
7. **Vulnerability Management**: NIST NVD correlated CVE inventory, CVSS scores, remediation tracking, status updates (New, Confirmed, In Progress, Fixed, Accepted Risk, False Positive), and CSV export.
8. **Threat Intelligence**: Centralized indicator repository (IP, domain, hash, URL), confidence scoring, threat classification, and one-click STIX 2.1 JSON export.
9. **Malware Analysis Lab**: Isolated defensive static analysis: SHA-256/SHA-1/MD5 cryptographic hashing, MIME magic byte detection, Shannon entropy metric calculation, and YARA signature heuristics.
10. **Phishing Detector**: Deep inspection of URLs and email bodies/headers for typosquatting, high-risk TLDs, homograph trickery, and urgency triggers.
11. **Windows Protection**: Real-time monitoring of authorized Windows endpoints, Microsoft Defender status, Windows Firewall profile states, and live process inspection.
12. **Network Monitor**: Authorized subnet inventory and passive flow log telemetry.
13. **Log Analyzer**: Multi-format log ingestion (Windows Event Log EVTX/XML, Syslog RFC 5424, Nginx/Apache Web Server, JSON) with brute force and privilege escalation pattern matching.
14. **Incident Response Center**: Full SOC incident lifecycle management, severity classification, forensic evidence tracking, and immutable audit timeline.
15. **Security Reports**: Publication-ready PDF generation with ReportLab and structured CSV data exports.
16. **AI Security Assistant**: Context-aware SOC analyst assistant with human-in-the-loop safeguards.
17. **Integrations**: Connectors for AbuseIPDB, VirusTotal, NIST NVD, SIEM, and webhooks.
18. **Settings**: Organization profile, SSRF restrictions, and TOTP MFA controls.
19. **Administration**: User accounts, RBAC, operational health diagnostics, and audit logs.

---

## Quickstart Guide

### 1. Backend Setup

```powershell
# Install dependencies
pip install -r backend/requirements.txt

# Run backend API server
$env:PYTHONPATH='backend'
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

The database schemas and initial baseline seeds will initialize automatically on startup.
- **Default Owner User**: `admin@cyberguard.io`
- **Default Password**: `CyberGuard2026!#`

### 2. Frontend Setup

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` in your browser.

### 3. Windows Protection Agent

```powershell
cd windows-agent
pip install psutil
python agent.py
```

The agent will register your workstation with the CyberGuard backend and begin transmitting regular telemetry heartbeats.

---

## Running Automated Tests

```powershell
$env:PYTHONPATH='backend'
pytest tests/test_api.py -v
```

All 6 automated tests verify:
- Authentication & JWT RBAC
- Strict SSRF network validator
- Malware static analysis & Shannon entropy calculation
- Phishing heuristics detection
- Windows endpoint registration & heartbeats
- Incident response lifecycle and audit timeline

---

## Docker Deployment

To launch the full production stack using Docker Compose:

```bash
docker-compose up --build
```
