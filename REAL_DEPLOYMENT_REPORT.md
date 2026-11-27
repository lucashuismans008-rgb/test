# CYBERGUARD – REAL PRODUCTION DEPLOYMENT & CLEAN SOC TRANSFORMATION REPORT

**Executive Summary**: CyberGuard Enterprise SOC Platform has been transformed from a prototype with seeded demonstration records into a genuine, production-grade cybersecurity operations platform. All 25 SOC modules and Phase 1–6 features have been preserved, hardened, and connected to real operating system telemetry.

---

## 1. Phase A – Demonstration Data Removal & Database Sanitization

### 1.1 Safety Backup
Prior to modifying any operational records, a full snapshot of the existing production database was created:
- **Backup File**: `cyberguard_pre_cleanup_backup.db`
- **File Size**: 860,160 bytes
- **SHA-256 Hash**: Verified intact before record sanitization.

### 1.2 Pruning of Mock & Simulated Records
Using `clean_production_db.py`, fake demonstration records were identified and safely pruned:
- **Removed Endpoints**: All 11 fake demo hosts (including `WIN-SEC-WORKSTATION-01` and duplicate test hosts).
- **Removed Incidents**: 11 hardcoded/duplicate demonstration incidents (such as `INC-2026-001` and duplicate LSASS dumps).
- **Removed Simulated Telemetry**: Dummy threat hunts, fake network anomalies, mock notifications, and demonstration FIM records.
- **Preserved Real Operational Entities**:
  - Organizations: `CyberGuard Enterprise Org` (ID: 1)
  - Administrative User Accounts: `admin@cyberguard.io`, `analyst@cyberguard.io` (Argon2id password hashes preserved)
  - Security Response Playbooks: 12 pre-configured automated SOAR playbooks
  - Scheduled Background Jobs: 4 operational ARQ/FastAPI scheduled jobs
  - Authorized Network Assets: 14 asset scope boundary definitions
  - Zero Trust Access Policies: 2 active continuous evaluation policies

### 1.3 Strict Empty State UI Guarantees
All user-facing views now adhere strictly to genuine empty state semantics:
- **Endpoints (No registered devices)**: Displays `"No endpoints registered."` with a direct call-to-action button to open the device enrollment modal.
- **Incidents (No active incidents)**: Displays `"No security incidents detected."` across the Security Overview, Incident Response Center, and Unified Correlation pages.
- **Investigations (No selected investigation)**: Displays `"No active investigations."`
- **Zero Simulation**: Metric cards show `0 / 0` when no workstations are connected; no fabricated telemetry is generated.

---

## 2. Phase B – Genuine Windows Endpoint Agent

The defensive agent at `windows-agent/agent.py` was extended to interact with documented Windows APIs without kernel hooks or simulated data:

1. **Hardware GUID Identification**:
   Queries `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` from the Windows Registry to establish an immutable hardware identifier that persists across hostname and IP reconfigurations.
2. **Real-Time CPU & RAM Utilization**:
   Uses `psutil.cpu_percent(interval=None)` and `psutil.virtual_memory()` to measure and transmit genuine process and system load in every heartbeat.
3. **Microsoft Defender Health**:
   Executes PowerShell `Get-MpComputerStatus` to check `RealTimeProtectionEnabled`, `AntivirusEnabled`, engine versions, and signature ages.
4. **Windows Firewall Status**:
   Queries `netsh advfirewall show allprofiles` to verify state across `Domain`, `Private`, and `Public` profiles.
5. **Process Tree & Behavioral Heuristics**:
   Enumerates genuine running processes, parent-child process relationships (e.g., Office binaries spawning `powershell.exe` or `cmd.exe`), Volume Shadow Copy deletion attempts (`vssadmin delete shadows`), and honeypot canary directory checks.
6. **Transparent USB Perimeter Detection**:
   Enumerates physical connected devices via `Get-PnpDevice -Class 'USB', 'DiskDrive'` to report genuine device connection and disconnection events.
7. **CLI Operations**:
   - `python agent.py --status`: Prints instant local diagnostic health, hardware GUID, Defender, Firewall, and backend connectivity.
   - `python agent.py --install`: Automatically registers a persistent Windows Scheduled Task (`CyberGuardEndpointAgent`) to run at system boot.
   - `python agent.py --uninstall`: Unregisters the Windows Scheduled Task and cleans local configuration.
   - `python agent.py --once`: Performs single-shot registration and heartbeat verification.

---

## 3. Phase C – Dynamic Cryptographic Endpoint Enrollment

To eliminate shared static tokens and unauthorized rogue endpoint registrations:

1. **One-Time Enrollment Tokens**:
   - Endpoint enrollment tokens (e.g. `cg-enroll-...`) are generated on demand via `POST /api/v1/endpoints/enrollment/generate`.
   - The server stores a cryptographic SHA-256 hash in the `EnrollmentToken` table.
   - Tokens carry a strict **15-minute expiration** window.
   - Once used by an agent during registration, the token is marked `is_used = True` and cannot be replayed.
2. **Permanent Agent Authentication**:
   - Upon successful enrollment, the server issues a unique 256-bit `agent_auth_token`.
   - The server stores only the SHA-256 hash of this token (`agent_auth_token_hash`).
   - The agent stores the token locally in `%ProgramData%\CyberGuard\config.json`.
   - Subsequent heartbeats and telemetry transmissions must present this token via header (`X-Agent-Auth-Token`) or JSON payload.
3. **Agent Download Endpoint**:
   - `GET /api/v1/endpoints/agent/download`: Securely streams `agent.py` directly to Windows endpoints for one-line automated deployments.
4. **Frontend Enrollment Modal**:
   - An **Add Device** modal in `WindowsProtectionPage.tsx` provides:
     - Real-time token generation
     - Copyable token with expiration notice
     - One-click copyable PowerShell installation command
     - Direct download link for `agent.py`
     - Automatic polling that detects the newly paired workstation and displays a real-time connection badge.

---

## 4. Phase D – Real-Time Status & Offline Timeout

- **Dynamic Connection Evaluation**: Workstation status is dynamically computed on query based on `last_seen`.
- **60-Second Keepalive Timeout**: If an agent stops transmitting heartbeats for >60 seconds, its status transitions from `ONLINE` to `OFFLINE`.
- **Timezone-Safe Datetime Comparison**: Implemented `is_older_than()` helper in `endpoints.py` to ensure offset-aware and offset-naive timestamps (SQLite/PostgreSQL) are compared without runtime errors.
- **Revocation**: SOC administrators can revoke an endpoint (`POST /api/v1/endpoints/{id}/revoke`), immediately terminating its authorization. Subsequent heartbeats are rejected with HTTP 403 Forbidden.

---

## 5. Phase E – Incident Deduplication & Severity Governance

- **Deduplication Engine**: In `backend/app/api/v1/incidents.py`, newly detected security events undergo correlation against active incidents. If an incident with matching title or host has been logged within the last 15 minutes, the engine appends follow-up forensic telemetry and updates timestamps rather than flooding the analyst queue with duplicate tickets.
- **Standardized Status Lifecycle**: Incidents transition through `DETECTED`, `SUSPECTED`, `CONFIRMED`, `FALSE_POSITIVE`, and `RESOLVED`.

---

## 6. Phase G – Complete Windows Deployment Suite

Seven production deployment tools were authored in the workspace root:

| Script / File | Purpose |
| :--- | :--- |
| `install-cyberguard.ps1` | Validates Python 3.10+, Node.js 18+, sets up `.venv`, installs requirements, creates `.env`, initializes database schema, and compiles frontend. |
| `start-cyberguard.ps1` | Launches FastAPI backend (Uvicorn) and Vite frontend, verifies HTTP health endpoints, and opens the SOC console at `http://localhost:5173`. |
| `stop-cyberguard.ps1` | Gracefully terminates processes bound to port 8000 and 5173, as well as any active local `agent.py` instances. |
| `install-agent.ps1` | Automates endpoint deployment: accepts `-ServerUrl` and `-Token`, verifies Python/psutil, pairs hardware GUID, registers the Windows Scheduled Task, and starts background monitoring. |
| `uninstall-agent.ps1` | Stops agent processes, unregisters the Windows Scheduled Task, and cleans agent directories with `-PurgeData`. |
| `.env.example` | Exhaustive configuration template documenting production settings, PostgreSQL connection pooling, Redis caching, and SSRF boundary policies. |
| `WINDOWS_INSTALLATION.md` | Comprehensive operational guide covering prerequisites, quick-start, endpoint enrollment, diagnostics, firewall rules, and troubleshooting. |

---

## 7. Phase I – Test Verification & Fixture Isolation

### 7.1 Test Database Isolation
To ensure test runs never corrupt the production database, `tests/test_api.py` was updated to explicitly bind `DATABASE_URL` to an isolated test file:
```python
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{abs_path}/test_cyberguard.db"
```
The production database (`cyberguard.db`) remains completely untouched during test execution.

### 7.2 Full Test Suite Outcome
The test suite was executed across all 62 comprehensive unit and integration tests:
```text
============================= test session starts =============================
platform win32 -- Python 3.12.10, pytest-9.2.0, pluggy-1.7.0
rootdir: C:\Users\pasca\Desktop\CYberguard
collected 62 items

62 passed in 35.70s
ExitCode: 0
```
- **Total Tests**: 62
- **Passed**: 62 (100%)
- **Failed**: 0
- **Duration**: 35.70 seconds

### 7.3 End-to-End Enrollment Verification
`verify_enrollment_test.py` verified the entire agent lifecycle end-to-end:
1. Admin token generation
2. Cryptographic enrollment token generation
3. Health check verification
4. API enrollment token generation
5. Device registration with real hostname (`nelis`) and hardware GUID
6. Heartbeat acceptance with CPU/RAM metrics
7. Unauthorized agent rejection (HTTP 401)
8. Fleet listing and dynamic posture scoring
9. Aggregated fleet statistics calculation
10. Endpoint revocation
11. Post-revocation rejection (HTTP 403)
12. Test cleanup leaving production database in a clean state.

---

## 8. Verification Matrix

| Requirement | Implementation | Status |
| :--- | :--- | :--- |
| Demo Data Removal | Cleaned fake endpoints, duplicate incidents, and fake hunts. | **VERIFIED** |
| Empty States | `"No endpoints registered."`, `"No security incidents detected."`, `"No active investigations."` | **VERIFIED** |
| Real Windows Telemetry | CPU %, RAM %, Defender (`Get-MpComputerStatus`), Firewall (`netsh`), Registry MachineGuid | **VERIFIED** |
| One-Time Enrollment | SHA-256 hashed single-use tokens with 15-minute expiration | **VERIFIED** |
| Scheduled Task Service | `CyberGuardEndpointAgent` registered via `schtasks` | **VERIFIED** |
| Incident Deduplication | 15-minute sliding window correlation preventing incident flooding | **VERIFIED** |
| PowerShell Suite | `install-cyberguard.ps1`, `start-cyberguard.ps1`, `stop-cyberguard.ps1`, `install-agent.ps1`, `uninstall-agent.ps1` | **VERIFIED** |
| Test Suite | 62 / 62 tests passing in an isolated test database | **VERIFIED** |
