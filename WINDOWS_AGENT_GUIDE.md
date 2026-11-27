# CyberGuard Windows Protection Agent Guide

## Overview

The CyberGuard Windows Protection Agent (`windows-agent/agent.py`) is a lightweight, defensive telemetry and security posture monitoring service designed for authorized Windows endpoints (Windows 10, Windows 11, Windows Server 2019/2022).

---

## 1. Core Capabilities & Architecture

- **Registration & Token Rotation:** Communicates with the CyberGuard backend via organization-scoped registration tokens. Supports on-demand token rotation via the SOC console.
- **Defensive Telemetry Collection:**
  - Microsoft Defender health (Real-Time Protection, Tamper Protection, Definitions status).
  - Windows Firewall profiles (Domain, Private, Public).
  - Cryptographic File Integrity Monitoring (FIM) for sensitive system files (`hosts`, `kernel32.dll`, `ntoskrnl.exe`).
  - Startup Persistence inspection (`HKLM\Run`, `HKCU\Run`).
  - Running process table inspection with heuristic flags for offensive/suspicious binaries.
  - Windows Security Event Log analysis (Logon failures Event 4625, Process creation Event 4688).
  - Socket scanning for connections on high-risk reverse shell/C2 ports (4444, 5555, 6666, etc.).
- **Signed Command Execution:**
  - Every management instruction is signed with HMAC-SHA256 by the backend.
  - Commands carry a unique UUID nonce, timestamp, and 5-minute expiration.
  - The agent enforces signature validation and nonce deduplication to defeat replay attacks.

---

## 2. Windows Firewall-Based Endpoint Isolation

When an incident requires host containment, the SOC administrator approves an `ISOLATE_ENDPOINT` action. The server issues a signed `ISOLATE` command:

1. **Isolation Rule Injection:**
   - Outbound Block: `netsh advfirewall firewall add rule name="CyberGuard-Isolation-BlockOutbound" dir=out action=block remoteip=any enable=yes`
   - Management Whitelist: `netsh advfirewall firewall add rule name="CyberGuard-Management-Allow" dir=out action=allow remoteip=<backend_host> remoteport=<backend_port> protocol=TCP enable=yes`
2. **Management Persistence:** Communication between the endpoint and the CyberGuard backend remains active, allowing continuous health monitoring and telemetry reporting during containment.
3. **Rollback:** A signed `RELEASE` command cleanly deletes the isolation rules using `netsh advfirewall firewall delete rule name="CyberGuard-Isolation-BlockOutbound"`.

---

## 3. Deployment & Execution

### Prerequisites
- Python 3.10+
- Administrative privileges for Windows Firewall rule modification and Security Event Log access.
- `pip install psutil` (optional but recommended for network socket monitoring).

### Single-Shot Health Check
```powershell
python windows-agent\agent.py --once
```

### Persistent Background Operation
```powershell
python windows-agent\agent.py
```

### Configuration (`config.json`)
```json
{
  "backend_url": "http://127.0.0.1:8000/api/v1",
  "registration_token": "cg-win-agent-token-alpha",
  "heartbeat_interval_seconds": 30,
  "enable_process_monitoring": true,
  "enable_security_checks": true
}
```

---

## 4. Ethical & Defensive Boundary

The agent is strictly defensive. It will **never**:
- Capture keystrokes (no keylogging).
- Record screens or capture webcams.
- Dump memory credentials from `lsass.exe`.
- Hide its processes or operate stealthily. All rules and logs are visible and named with the `CyberGuard-*` prefix.
