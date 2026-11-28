"""
Tests for CyberGuard EDR Advanced 8-Module Architecture:
1. Live Interactive Forensic Terminal (Dispatch & Blocklist)
2. YARA Scanning Engine (Dispatch & Builtin Rules)
3. MITRE ATT&CK Matrix & Detection Heatmap
4. Sysmon & Windows Event Log Deep Collector
5. Memory Forensics & Process Injection Detector
6. Windows Defender Cloud Orchestrator
7. Automated Response Playbook Builder (CRUD & Toggle)
8. Software Vulnerability & Patch Auditor
"""
import sys
import os
import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend")))
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'test_cyberguard.db')).replace(chr(92), '/')}"

from httpx import AsyncClient, ASGITransport
from app.main import app
from app.core.security import create_access_token
from app.core.database import init_db, AsyncSessionLocal
from app.core.init_data import seed_initial_data
from app.models.entities import Endpoint, EndpointStatus, Organization, User
from sqlalchemy import select
import asyncio


@pytest.fixture(scope="session", autouse=True)
def seed_database_once():
    """Seed the database once per test session before any tests run."""
    async def _seed():
        await init_db()
        await seed_initial_data()
        async with AsyncSessionLocal() as db:
            org_res = await db.execute(select(Organization))
            org = org_res.scalars().first()
            if org:
                ep_res = await db.execute(select(Endpoint).where(Endpoint.id == 1))
                ep = ep_res.scalars().first()
                if not ep:
                    test_ep = Endpoint(
                        id=1,
                        organization_id=org.id,
                        hostname="WIN-SEC-TEST",
                        device_id="test-device-uuid-1",
                        ip_address="192.168.1.100",
                        status=EndpointStatus.ONLINE,
                        defender_status="Active & Real-Time Protection Enabled",
                        firewall_status="Enabled (Domain, Private, Public Profiles Active)",
                        protection_status={"real_time_monitoring": True},
                        blocked_ips=[]
                    )
                    db.add(test_ep)
                    await db.commit()

    asyncio.run(_seed())


async def get_auth_token():
    async with AsyncSessionLocal() as db:
        res = await db.execute(select(User).where(User.email == "admin@cyberguard.io"))
        user = res.scalars().first()
        if not user:
            res = await db.execute(select(User))
            user = res.scalars().first()
        return create_access_token(
            subject=str(user.id),
            role=user.role.value
        )


@pytest.mark.asyncio
async def test_forensic_terminal_dispatch_and_blocklist():
    """Verify terminal execution handles normal commands and blocks dangerous commands."""
    token = await get_auth_token()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        headers = {"Authorization": f"Bearer {token}"}

        # 1. Normal command
        res = await ac.post(
            "/api/v1/endpoints/1/terminal/exec",
            headers=headers,
            json={"command": "Get-Process | Select-Object -First 5", "shell": "powershell", "timeout_seconds": 30}
        )
        assert res.status_code == 200
        data = res.json()
        assert data["status"] in ("PENDING", "SUCCESS")
        assert "log_id" in data

        # 2. Blocklisted command
        res_blocked = await ac.post(
            "/api/v1/endpoints/1/terminal/exec",
            headers=headers,
            json={"command": "format C: /y", "shell": "powershell", "timeout_seconds": 30}
        )
        assert res_blocked.status_code == 200
        blocked_data = res_blocked.json()
        assert blocked_data["status"] == "BLOCKED"
        assert "blocklist" in blocked_data["output"].lower()

        # 3. Terminal audit logs
        logs_res = await ac.get("/api/v1/endpoints/1/terminal/logs", headers=headers)
        assert logs_res.status_code == 200
        logs = logs_res.json()
        assert len(logs) >= 2
        commands = [l["command"] for l in logs]
        assert "format C: /y" in commands


@pytest.mark.asyncio
async def test_yara_scanning_engine():
    """Verify YARA builtin rules listing and scan command dispatch."""
    token = await get_auth_token()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        headers = {"Authorization": f"Bearer {token}"}

        # 1. Built-in rules
        rules_res = await ac.get("/api/v1/endpoints/yara-rules/builtin", headers=headers)
        assert rules_res.status_code == 200
        rules = rules_res.json()
        assert any(r["name"] == "LockBit_Ransomware" for r in rules)
        assert any(r["name"] == "Cobalt_Strike_Beacon" for r in rules)

        # 2. Dispatch YARA scan
        scan_res = await ac.post(
            "/api/v1/endpoints/1/yara-scans/run",
            headers=headers,
            json={"target_path": "C:\\Windows\\Temp", "rule_name": "LockBit_Ransomware"}
        )
        assert scan_res.status_code == 200
        scan_data = scan_res.json()
        assert scan_data["rule_name"] == "LockBit_Ransomware"
        assert scan_data["status"] == "PENDING"

        # 3. Scan history
        hist_res = await ac.get("/api/v1/endpoints/1/yara-scans", headers=headers)
        assert hist_res.status_code == 200
        assert len(hist_res.json()) >= 1


@pytest.mark.asyncio
async def test_mitre_attack_heatmap():
    """Verify MITRE ATT&CK matrix aggregation endpoint."""
    token = await get_auth_token()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        headers = {"Authorization": f"Bearer {token}"}

        res = await ac.get("/api/v1/endpoints/mitre-heatmap", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert "tactics" in data
        assert "total_detections" in data
        assert len(data["tactics"]) >= 10


@pytest.mark.asyncio
async def test_sysmon_events_collector():
    """Verify Sysmon / Event log retrieval endpoint."""
    token = await get_auth_token()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        headers = {"Authorization": f"Bearer {token}"}

        res = await ac.get("/api/v1/endpoints/1/sysmon-events", headers=headers)
        assert res.status_code == 200
        assert isinstance(res.json(), list)


@pytest.mark.asyncio
async def test_memory_forensics_dispatch():
    """Verify memory forensics scan dispatch and findings."""
    token = await get_auth_token()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        headers = {"Authorization": f"Bearer {token}"}

        # 1. Trigger memory scan
        res = await ac.post("/api/v1/endpoints/1/memory-scan?pid=1234", headers=headers)
        assert res.status_code == 200
        assert "command_id" in res.json()

        # 2. Retrieve findings
        findings_res = await ac.get("/api/v1/endpoints/1/memory-findings", headers=headers)
        assert findings_res.status_code == 200
        assert isinstance(findings_res.json(), list)


@pytest.mark.asyncio
async def test_defender_cloud_orchestrator():
    """Verify Windows Defender actions dispatch and status retrieval."""
    token = await get_auth_token()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        headers = {"Authorization": f"Bearer {token}"}

        # 1. Status
        status_res = await ac.get("/api/v1/endpoints/1/defender/status", headers=headers)
        assert status_res.status_code == 200
        assert "defender_status" in status_res.json()

        # 2. Action: Quick Scan
        action_res = await ac.post(
            "/api/v1/endpoints/1/defender/action",
            headers=headers,
            json={"action": "QUICK_SCAN"}
        )
        assert action_res.status_code == 200
        assert action_res.json()["command_type"] == "DEFENDER_QUICK_SCAN"

        # 3. Action: Invalid action validation
        invalid_res = await ac.post(
            "/api/v1/endpoints/1/defender/action",
            headers=headers,
            json={"action": "INVALID_ACTION"}
        )
        assert invalid_res.status_code == 400


@pytest.mark.asyncio
async def test_automated_playbooks_crud():
    """Verify Playbook rule creation, listing, toggle, and deletion."""
    token = await get_auth_token()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        headers = {"Authorization": f"Bearer {token}"}

        # 1. Create playbook rule
        create_res = await ac.post(
            "/api/v1/endpoints/playbooks",
            headers=headers,
            json={
                "name": "Auto-Isolate on Ransomware Burst",
                "description": "Immediately cut off host network if mass encryption is detected",
                "trigger_type": "RANSOMWARE_BURST",
                "condition_config": {"threshold": 10},
                "action_type": "ISOLATE_HOST"
            }
        )
        assert create_res.status_code == 201
        rule = create_res.json()
        rule_id = rule["id"]
        assert rule["is_active"] is True

        # 2. List playbooks
        list_res = await ac.get("/api/v1/endpoints/playbooks", headers=headers)
        assert list_res.status_code == 200
        rules = list_res.json()
        assert any(r["id"] == rule_id for r in rules)

        # 3. Toggle playbook
        toggle_res = await ac.post(f"/api/v1/endpoints/playbooks/{rule_id}/toggle", headers=headers)
        assert toggle_res.status_code == 200
        assert toggle_res.json()["is_active"] is False

        # 4. Delete playbook
        del_res = await ac.delete(f"/api/v1/endpoints/playbooks/{rule_id}", headers=headers)
        assert del_res.status_code == 204


@pytest.mark.asyncio
async def test_software_cve_audit_endpoints():
    """Verify software inventory list and audit trigger dispatch."""
    token = await get_auth_token()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        headers = {"Authorization": f"Bearer {token}"}

        # 1. Trigger audit
        audit_res = await ac.post("/api/v1/endpoints/1/software-audit", headers=headers)
        assert audit_res.status_code == 200
        assert "command_id" in audit_res.json()

        # 2. Get installed software inventory
        sw_res = await ac.get("/api/v1/endpoints/1/installed-software", headers=headers)
        assert sw_res.status_code == 200
        assert isinstance(sw_res.json(), list)
