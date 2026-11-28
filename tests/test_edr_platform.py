"""
CyberGuard Windows EDR & Autonomous Defense Test Suite
Tests:
- EDR detection ingestion & response engine evaluation
- Real-time process termination signed command dispatch
- Network defense: outbound IP blocking & safety checks
- Quarantine module: file isolation, XOR obfuscation, restore & shred
- File Integrity Monitoring (FIM): baseline approval & change tracking
- Threat Intelligence reputation lookup (hashes, IPs, domains)
- Protection status & security policy configuration
"""

import sys
import os
import pytest
import uuid
import tempfile

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend")))
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'test_cyberguard.db')).replace(chr(92), '/')}"

from httpx import AsyncClient, ASGITransport
import asyncio
from app.main import app
from app.core.security import sign_agent_command, verify_agent_command_signature
from app.core.config import settings
from app.core.database import init_db, AsyncSessionLocal
from app.core.init_data import seed_initial_data
from app.models.entities import Endpoint, EndpointStatus, Organization
from sqlalchemy import select

# Import agent quarantine functions
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "windows-agent")))
import agent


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


@pytest.mark.asyncio
async def test_agent_command_cryptographic_signing():
    """Verify HMAC-SHA256 signature generation and verification for agent commands."""
    cmd_id = str(uuid.uuid4())
    nonce = str(uuid.uuid4())
    endpoint_id = 1
    cmd_type = "TERMINATE_PROCESS"
    payload = {"pid": 4320, "process_name": "malicious_dropper.exe"}
    issued_at = "2026-11-28T01:00:00"
    expires_at = "2026-11-28T01:15:00"

    sig = sign_agent_command(
        signing_key=settings.SECRET_KEY,
        command_id=cmd_id,
        endpoint_id=endpoint_id,
        command_type=cmd_type,
        payload=payload,
        nonce=nonce,
        issued_at=issued_at,
        expires_at=expires_at
    )
    assert len(sig) == 64  # SHA256 hex digest

    # Verify signature matches
    valid = verify_agent_command_signature(
        signing_key=settings.SECRET_KEY,
        command_id=cmd_id,
        endpoint_id=endpoint_id,
        command_type=cmd_type,
        payload=payload,
        nonce=nonce,
        issued_at=issued_at,
        expires_at=expires_at,
        signature=sig
    )
    assert valid is True

    # Tampered payload should fail verification
    tampered = verify_agent_command_signature(
        signing_key=settings.SECRET_KEY,
        command_id=cmd_id,
        endpoint_id=endpoint_id,
        command_type=cmd_type,
        payload={"pid": 9999},  # altered
        nonce=nonce,
        issued_at=issued_at,
        expires_at=expires_at,
        signature=sig
    )
    assert tampered is False


def test_agent_quarantine_neutralization_and_restore():
    """Tests local file quarantine, XOR obfuscation, and deobfuscation/restore."""
    with tempfile.TemporaryDirectory() as tmpdir:
        test_file = os.path.join(tmpdir, "suspicious_payload.bin")
        original_bytes = b"MZ\x90\x00\x03\x00\x00\x00DO_NOT_RUN_EVIL_PAYLOAD_TEST"
        with open(test_file, "wb") as f:
            f.write(original_bytes)

        # Quarantine
        ok, msg, meta = agent.quarantine_file_local(test_file, "Unit test quarantine")
        assert ok is True
        assert not os.path.exists(test_file)  # original removed
        assert meta["status"] == "QUARANTINED"
        sha = meta["sha256"]

        # Restore
        rok, rmsg = agent.restore_quarantined_file_local(sha)
        assert rok is True
        assert os.path.exists(test_file)
        with open(test_file, "rb") as f:
            restored_bytes = f.read()
        assert restored_bytes == original_bytes

        # Re-quarantine and shred
        agent.quarantine_file_local(test_file, "Test delete")
        dok, dmsg = agent.delete_quarantined_file_local(sha)
        assert dok is True


@pytest.mark.asyncio
async def test_threat_intel_lookup_api():
    """Verify threat intel query endpoint returns proper classifications."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Login
        login = await client.post("/api/v1/auth/login", json={
            "email": "admin@cyberguard.io",
            "password": "CyberGuard2026!#"
        })
        token = login.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Query known bad IP
        res = await client.post(
            "/api/v1/endpoints/1/threat-intel/lookup",
            headers=headers,
            json={"query_type": "ip", "value": "198.51.100.45"}
        )
        assert res.status_code == 200
        data = res.json()
        assert data["reputation"] == "MALICIOUS"
        assert data["score"] >= 90

        # Query clean IP
        res_clean = await client.post(
            "/api/v1/endpoints/1/threat-intel/lookup",
            headers=headers,
            json={"query_type": "ip", "value": "8.8.8.8"}
        )
        assert res_clean.status_code == 200
        assert res_clean.json()["reputation"] == "CLEAN"


@pytest.mark.asyncio
async def test_protection_status_and_policies_api():
    """Verify endpoint protection shields status and security policy management."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        login = await client.post("/api/v1/auth/login", json={
            "email": "admin@cyberguard.io",
            "password": "CyberGuard2026!#"
        })
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

        # Get protection status
        prot_res = await client.get("/api/v1/endpoints/1/protection-status", headers=headers)
        assert prot_res.status_code == 200
        prot_data = prot_res.json()
        assert "shields" in prot_data
        assert "real_time_monitoring" in prot_data["shields"]

        # Get security policy
        pol_res = await client.get("/api/v1/endpoints/security-policies", headers=headers)
        assert pol_res.status_code == 200
        pol_data = pol_res.json()
        assert pol_data["real_time_monitoring"] is True

        # Update security policy
        update_res = await client.put(
            "/api/v1/endpoints/security-policies",
            headers=headers,
            json={"auto_isolation_threshold": "CRITICAL", "scan_interval_seconds": 15}
        )
        assert update_res.status_code == 200
        assert update_res.json()["auto_isolation_threshold"] == "CRITICAL"
        assert update_res.json()["scan_interval_seconds"] == 15


@pytest.mark.asyncio
async def test_process_termination_command_generation():
    """Verify SOC analyst can dispatch signed process termination commands."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        login = await client.post("/api/v1/auth/login", json={
            "email": "admin@cyberguard.io",
            "password": "CyberGuard2026!#"
        })
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

        res = await client.post(
            "/api/v1/endpoints/1/terminate-process",
            headers=headers,
            json={"pid": 9876, "process_name": "cobalt_strike_beacon.exe", "reason": "Behavioral test termination"}
        )
        assert res.status_code == 200
        assert "command_id" in res.json()


@pytest.mark.asyncio
async def test_network_ip_blocking_command():
    """Verify firewall IP blocking command generation."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        login = await client.post("/api/v1/auth/login", json={
            "email": "admin@cyberguard.io",
            "password": "CyberGuard2026!#"
        })
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

        res = await client.post(
            "/api/v1/endpoints/1/network/block-ip",
            headers=headers,
            json={"remote_ip": "194.26.29.112", "reason": "LockBit C2 block"}
        )
        assert res.status_code == 200
        assert "command_id" in res.json()
