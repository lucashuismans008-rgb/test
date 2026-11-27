# CyberGuard Windows Agent – Security & Deployment Guide

**Target OS:** Windows 10 / Windows 11 / Windows Server 2019+  
**Architecture:** x64 / ARM64  
**Runtime:** Python 3.10+ (Standalone script or PyInstaller binary)  

---

## 1. Agent Architecture & Threat Model

The CyberGuard Windows Agent is a defensive companion service that monitors local host security posture, forwards process and network telemetry to the SOC, and applies defensive containment actions (firewall rules, process termination) authorized by SOC analysts.

### Security Guarantees:
1. **Pull-Only Command Model:** The agent never listens on incoming ports. It polls the server outbound over HTTPS (`/api/v1/endpoints/agent/commands/{id}`).
2. **Cryptographic Command Verification:** All commands sent by the server contain an HMAC-SHA256 signature calculated with the organization registration token. The agent verifies the signature locally before executing any action.
3. **No Arbitrary Remote Code Execution:** The agent only implements predetermined, auditable defensive handlers (`ISOLATE`, `RELEASE`, `COLLECT_TELEMETRY`, `PING`). Arbitrary shell execution is completely absent.
4. **Mutual Identification:** The agent authenticates every heartbeat and poll using its unique `agent_auth_token` and hardware UUID `device_id`.

---

## 2. Windows Enrollment Methods

### Option A: One-Time Single-Use Enrollment Token (Recommended for High Security)
1. In the CyberGuard SOC Dashboard, navigate to **Endpoint Protection** -> **Add Device**.
2. Click **Generate Enrollment Token**. This creates an ephemeral token valid for 60 minutes.
3. On the Windows host, execute:
   ```powershell
   powershell -ExecutionPolicy Bypass -Command "Invoke-WebRequest -Uri 'https://api.yourdomain.com/api/v1/endpoints/agent/download' -OutFile 'agent.py'; python agent.py --server 'https://api.yourdomain.com' --token 'ENROLLMENT_TOKEN_HERE'"
   ```
4. The server links the device, revokes the single-use token, and issues a permanent device auth token.

### Option B: Organization Static Registration Token (For Group Policy / Mass Deployment)
1. Copy the organization token from **Settings** -> **Agent Registration Token**.
2. Deploy via GPO or SCCM startup script:
   ```cmd
   python agent.py --server "https://api.yourdomain.com" --token "ORGANIZATION_STATIC_TOKEN"
   ```

---

## 3. Host Hardening & Capabilities

When running with Administrative privileges (`Run as Administrator`), the agent enforces:
- **Host Network Isolation:** Configures local Windows Firewall rules (`netsh advfirewall firewall add rule`) blocking all outbound and inbound traffic except HTTPS communication to the CyberGuard server.
- **Ransomware Mitigation:** Detects rapid file encryption loops, shadow copy deletion (`vssadmin delete shadows`), and unauthorized backup tampering.
- **Process Lineage Telemetry:** Captures suspicious parent-child process pairs (`powershell.exe` spawned from `winword.exe` or `excel.exe`).
- **USB Storage Blocking:** Monitors USB attachment events and applies Windows Storage Device Policies.

---

## 4. Operational Commands

To run the agent in the foreground:
```powershell
python windows-agent\agent.py
```

To run the agent as a persistent Windows Service:
```powershell
python windows-agent\agent.py --install-service
```
