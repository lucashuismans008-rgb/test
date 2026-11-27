# CYBERGUARD WINDOWS ENDPOINT AGENT INSTALLATION GUIDE

This document describes how to deploy the CyberGuard Windows Endpoint Agent across your personal PC, teammates' laptops, and remote Windows Server infrastructure.

---

## 1. Prerequisites

1. **Operating System:** Windows 10, Windows 11, Windows Server 2016/2019/2022/2025 (64-bit).
2. **Python Runtime:** Python 3.10+ (Standard Python from python.org or Microsoft Store).
3. **PowerShell:** Version 5.1 or PowerShell 7.
4. **Internet Connectivity:** Outbound HTTPS access to your CyberGuard backend (e.g. `https://cyberguard-backend.onrender.com`).
5. **Privileges:** Administrator privileges for persistent boot installation (`schtasks /SC ONSTART`).

---

## 2. Generating an Enrollment Token

Before installing on any computer, generate a single-use token from the SOC Console:

1. Open your CyberGuard Dashboard:
   `https://cyberguardd-7jkpapkst-bjornjojo5-6954s-projects.vercel.app/`
2. Navigate to **Endpoints & Network** -> **Windows Protection**.
3. Click **Add Device** / **Enroll Workstation**.
4. The dashboard will generate a 15-minute token (e.g. `cg-enroll-aB9...`) and provide a pre-filled PowerShell command.

---

## 3. Remote Workstation Installation (One-Line Command)

On the target computer, open PowerShell as **Administrator** and run:

```powershell
powershell -ExecutionPolicy Bypass -Command "Invoke-WebRequest -Uri 'https://cyberguard-backend.onrender.com/api/v1/endpoints/agent/download' -OutFile '$env:TEMP\agent.py'; python '$env:TEMP\agent.py' --server 'https://cyberguard-backend.onrender.com' --token 'YOUR_ENROLLMENT_TOKEN' --install"
```

*Replace `https://cyberguard-backend.onrender.com` with your active cloud backend URL, and `YOUR_ENROLLMENT_TOKEN` with the generated token.*

---

## 4. Manual Script Installation (Using `install-agent.ps1`)

If you have downloaded the CyberGuard repository or files onto the target computer:

```powershell
# Run from repository root or directory containing install-agent.ps1:
.\install-agent.ps1 -ServerUrl "https://cyberguard-backend.onrender.com" -Token "cg-enroll-YOUR_TOKEN"
```

### What `install-agent.ps1` does automatically:
1. Verifies Python 3.10+ runtime and installs `requests` and `psutil` if missing.
2. Creates the target directory at `%ProgramData%\CyberGuard`.
3. Copies or downloads `agent.py`.
4. Executes the initial registration handshake (`--once`), generating a persistent device GUID and storing credentials in `%ProgramData%\CyberGuard\config.json`.
5. Creates a persistent Windows Scheduled Task (`CyberGuardEndpointAgent`) configured to launch with `SYSTEM` privileges automatically upon system startup.

---

## 5. Diagnostic Verification & Health Checking

To check whether the agent on any computer is communicating with the SOC:

```powershell
python "C:\ProgramData\CyberGuard\agent.py" --status
```

### Sample Expected Output:
```text
==================================================================
          CYBERGUARD WINDOWS PROTECTION AGENT STATUS              
==================================================================
Hostname:       LAPTOP-SEC-01
Device ID:      c94511d7-21a4-4a09-9fc6-578f1883195f
Backend URL:    https://cyberguard-backend.onrender.com/api/v1
Endpoint ID:    4
Auth Token:     Present
Defender:       Real-Time Protection Active (Signature 1.403.2201.0)
Firewall:       DomainProfile: ON, PrivateProfile: ON, PublicProfile: ON
Backend Health: OK (200)
==================================================================
```

---

## 6. How Remote Friends & Employees Connect

Your friends do not need access to your local network. Because the backend is deployed to a public HTTPS cloud URL:
1. You generate an enrollment token in your SOC console and send them the one-line PowerShell command.
2. They paste it into PowerShell on their computer.
3. Their machine immediately registers with your central CyberGuard dashboard.
4. You will see their computer appear under **Windows Protection** with real Defender status, firewall state, CPU/RAM usage, and active process trees.

---

## 7. Uninstallation

To cleanly decommission an endpoint and remove the background task:

```powershell
python "C:\ProgramData\CyberGuard\agent.py" --uninstall
Remove-Item -Recurse -Force "$env:ProgramData\CyberGuard"
```
