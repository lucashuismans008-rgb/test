# CyberGuard Enterprise SOC – Windows Installation & Operations Guide

This guide details the complete deployment, endpoint agent enrollment, and administrative operations for **CyberGuard Enterprise SOC Platform** on Microsoft Windows 10, Windows 11, and Windows Server 2019/2022.

---

## 1. System Requirements

### Hardware Requirements
- **Central SOC Server**:
  - CPU: 2+ Cores (4+ recommended for production)
  - RAM: 4 GB minimum (8 GB recommended)
  - Disk: 10 GB free space for telemetry logs, incident timelines, and database storage
- **Monitored Windows Workstations (Agent)**:
  - CPU: Any x64 processor
  - RAM: 50 MB overhead
  - Network: HTTP/HTTPS connectivity to central SOC server (TCP port 8000 or 443)

### Software Requirements
- **Windows OS**: Windows 10 (Build 1809+), Windows 11, or Windows Server 2019/2022/2025.
- **Python**: Version 3.10 or higher ([python.org](https://www.python.org/downloads/)). Check *Add Python to PATH* during installation.
- **Node.js**: Version 18.0 or higher ([nodejs.org](https://nodejs.org/)).
- **PowerShell**: PowerShell 5.1 (built-in) or PowerShell 7+.

---

## 2. Quick Start: Deploy Central SOC Server

Run the automated installation script in an elevated PowerShell prompt:

```powershell
# 1. Open PowerShell in the project directory
Set-Location -Path "C:\Users\pasca\Desktop\CYberguard"

# 2. Run automated installer
powershell -ExecutionPolicy Bypass -File .\install-cyberguard.ps1
```

The installer automatically:
1. Validates Python runtime and Node.js environment.
2. Creates a Python virtual environment (`.venv`).
3. Installs backend dependencies (`fastapi`, `uvicorn`, `sqlalchemy`, `aiosqlite`, `psutil`, `requests`).
4. Generates an encrypted `.env` configuration file with a unique secret key.
5. Initializes the database schema and verifies table migrations.
6. Installs frontend packages and compiles the production bundle.

### Starting CyberGuard
To launch the backend API and frontend dashboard:

```powershell
powershell -ExecutionPolicy Bypass -File .\start-cyberguard.ps1
```

Once started:
- **SOC Web Dashboard**: [http://localhost:5173](http://localhost:5173)
- **REST API Gateway**: [http://localhost:8000/api/v1](http://localhost:8000/api/v1)
- **Interactive Swagger Docs**: [http://localhost:8000/docs](http://localhost:8000/docs)

**Default Initial Credentials**:
- **Email**: `admin@cyberguard.enterprise`
- **Password**: `password123` *(Prompted to change to a strong password on initial login)*

### Stopping CyberGuard
To cleanly stop background API servers and frontend processes:

```powershell
powershell -ExecutionPolicy Bypass -File .\stop-cyberguard.ps1
```

---

## 3. Real Windows Endpoint Agent Enrollment

CyberGuard does **not** simulate computers or fabricate dashboard data. To monitor genuine endpoints and receive real OS telemetry:

### Step A: Generate Enrollment Token in the SOC Console
1. Log in to the CyberGuard dashboard at `http://localhost:5173`.
2. Navigate to **Endpoints & Network > Windows Protection** (or click **Add First Device** on the empty state banner).
3. Click the cyan **Add Device** button in the header.
4. The system cryptographically generates a one-time enrollment token (e.g., `cg-enroll-a1b2c3...`) with:
   - SHA-256 hash stored in the server database.
   - 15-minute expiration window.
   - Single-use policy (invalidated immediately after device pairing).

### Step B: Run Agent Installer on Target Workstation
On the Windows computer to be monitored, open PowerShell as **Administrator** and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\install-agent.ps1 -ServerUrl "http://<SOC_SERVER_IP>:8000" -Token "<ENROLLMENT_TOKEN>"
```

*Replace `<SOC_SERVER_IP>` with your SOC server's LAN/WAN IP and `<ENROLLMENT_TOKEN>` with the token generated in Step A.*

The script performs the following actions:
1. Verifies local Python runtime and installs `psutil` and `requests`.
2. Stages `agent.py` in `%ProgramData%\CyberGuard\agent.py`.
3. Queries the hardware registry GUID (`HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`) for immutable hardware identification.
4. Exchanges the one-time enrollment token for a permanent authenticated agent token.
5. Registers a persistent Windows Scheduled Task named `CyberGuardEndpointAgent` to run automatically at system boot with elevated privileges.
6. Launches background monitoring and transmits initial heartbeat telemetry.

### Step C: Verify Connection
1. Return to the SOC Console. The enrollment modal will display:
   > **Enrollment Successful! Endpoint `<HOSTNAME>` connected and sending telemetry.**
2. The workstation will immediately appear in the **Windows Protection** table with real metrics:
   - **Hostname**: Real Windows computer name (e.g. `nelis`).
   - **OS / IP**: Windows build, edition, and local network IPv4 address.
   - **Defender Posture**: Real-time protection status via PowerShell `Get-MpComputerStatus`.
   - **Windows Firewall**: State of Domain, Private, and Public profiles via `netsh advfirewall`.
   - **EDR Risk Score**: Real dynamic score computed from ongoing system telemetry.
   - **CPU & RAM**: Actual real-time hardware resource consumption.

---

## 4. Agent Diagnostics & Local Commands

To verify agent status or troubleshoot communication locally on the workstation:

```powershell
# Check agent health, hardware GUID, Defender status, and server connectivity:
python "C:\ProgramData\CyberGuard\agent.py" --status

# Run a single-shot telemetry heartbeat without starting the background loop:
python "C:\ProgramData\CyberGuard\agent.py" --server "http://localhost:8000" --once

# Register the persistent Windows Scheduled Task:
python "C:\ProgramData\CyberGuard\agent.py" --install

# Unregister the Windows Scheduled Task:
python "C:\ProgramData\CyberGuard\agent.py" --uninstall
```

### Telemetry Collected by the Agent
The CyberGuard endpoint agent provides transparent, defensive monitoring:
- **Process Activity**: New process creation, command-line arguments, parent-child process tree relationships (e.g. `winword.exe` spawning `powershell.exe`).
- **Antivirus Status**: Microsoft Defender health, real-time protection enabled/disabled, signature definitions age.
- **Firewall Status**: State of all three Windows Firewall profiles (Domain, Private, Public).
- **USB Device Monitoring**: Connection and removal of USB mass storage devices and peripherals.
- **File Integrity Monitoring (FIM)**: Changes to critical monitored system directories and startup paths.
- **Heartbeat & System Resources**: Continuous keepalive heartbeats every 10 seconds including real CPU % and Memory %.

---

## 5. Unregistering and Uninstalling

### Revoking an Endpoint from the SOC
1. In the **Windows Protection** table, find the workstation.
2. Click the red **Revoke** (trash) icon in the Forensics column.
3. Confirm revocation. The server invalidates the agent auth token; any future heartbeats or alerts from that endpoint will be rejected (HTTP 403 Forbidden).

### Uninstalling the Agent from the Workstation
Run the uninstaller script in an elevated PowerShell prompt:

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall-agent.ps1 -PurgeData
```

This stops running agent processes, deletes the `CyberGuardEndpointAgent` scheduled task, and cleans `%ProgramData%\CyberGuard`.

---

## 6. Production Hardening & Architecture

### PostgreSQL 16 & Redis 7 (Production Deployment)
For high-volume multi-agent enterprise deployments:
1. Update `.env`:
   ```ini
   DATABASE_URL="postgresql+asyncpg://cyberguard_user:YourSecurePassword@localhost:5432/cyberguard_db"
   REDIS_URL="redis://localhost:6379/0"
   ENVIRONMENT="production"
   ```
2. Run database migrations:
   ```powershell
   python -c "import asyncio; from backend.app.core.database import init_db; asyncio.run(init_db())"
   ```

### Nginx Reverse Proxy & HTTPS (Port 443)
In enterprise environments, terminate TLS using the included `docker/nginx/nginx.conf` or install Nginx for Windows:
- Forward `/api/v1` and `/docs` to `http://127.0.0.1:8000`.
- Forward `/` to the compiled static frontend files in `frontend/dist`.
- Configure TLS 1.3 certificates and modern security headers (`HSTS`, `X-Content-Type-Options`, `Content-Security-Policy`).

### Windows Firewall Configuration
Ensure the backend port is accessible from monitored workstations across your LAN:
```powershell
# Allow inbound TCP 8000 for agent telemetry:
New-NetFirewallRule -DisplayName "CyberGuard SOC API" -Direction Inbound -LocalPort 8000 -Protocol TCP -Action Allow
```

---

## 7. Troubleshooting

| Issue | Cause | Resolution |
| :--- | :--- | :--- |
| `ExecutionPolicy` error running scripts | PowerShell default script execution restricted | Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` before invoking `.ps1` scripts |
| Port 8000 or 5173 `ECONNREFUSED` | Previous process still bound to port or backend failed startup | Run `.\stop-cyberguard.ps1`, verify `backend.log`, and restart with `.\start-cyberguard.ps1` |
| Agent reports `Enrollment token invalid or expired` | Token exceeded 15-minute window or was already used | Generate a fresh token in **Windows Protection > Add Device** |
| Defender status shows `Warning` | Real-time protection is disabled on workstation | Open Windows Security > Virus & threat protection > Turn on Real-time protection |
| Endpoint shows `OFFLINE` after 60 seconds | Workstation stopped sending heartbeats or lost network | Check workstation network connectivity and inspect `%ProgramData%\CyberGuard\agent.log` |
