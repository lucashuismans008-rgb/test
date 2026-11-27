# CyberGuard Windows Protection Agent

The CyberGuard Windows Agent is a lightweight companion telemetry service that reports defensive security posture and endpoint health to your CyberGuard SOC platform.

## Features
- **Endpoint Registration**: Automatic inventory of hostname, Windows OS build, IP, and MAC address.
- **Security Posture Auditing**: Real-time auditing of Microsoft Defender status and Windows Firewall profile states.
- **Process Telemetry**: Continuous monitoring of running processes and resource utilization (CPU, memory).
- **Heuristic Indicators**: Identifies anomalous binary naming patterns.
- **Strict Privacy**: Never collects personal documents, keystrokes, browser history, or confidential files.
- **Transparent & Visible**: Runs in user space or as an authorized Windows Service under explicit administrator control.

## Installation & Running

1. **Prerequisites**: Python 3.10+ on Windows.
   ```powershell
   pip install psutil
   ```

2. **Configure Backend Connection**:
   Edit `config.json` to point to your CyberGuard server:
   ```json
   {
     "backend_url": "http://127.0.0.1:8000/api/v1",
     "registration_token": "cg-win-agent-token-alpha",
     "heartbeat_interval_seconds": 30
   }
   ```

3. **Run the Agent**:
   ```powershell
   python agent.py
   ```

4. **Run as a Windows Service** (Optional):
   Use NSSM (Non-Sucking Service Manager) or Windows Task Scheduler to run `python agent.py` on workstation startup.
