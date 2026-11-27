import asyncio
import os
import sys
import secrets
import hashlib
import socket
import platform
from datetime import datetime, timezone, timedelta

# Ensure backend is on sys.path
root_dir = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(root_dir, "backend"))

from app.core.database import AsyncSessionLocal, init_db
from app.models.entities import Endpoint, EnrollmentToken, User
from app.core.security import create_access_token
from app.main import app
from sqlalchemy import select
from httpx import ASGITransport
import httpx


async def verify_enrollment():
    print("=" * 60)
    print("CYBERGUARD END-TO-END ENROLLMENT & TELEMETRY VERIFICATION")
    print("=" * 60)

    await init_db()

    # 1. Get admin user (try both possible seed emails)
    async with AsyncSessionLocal() as session:
        admin = None
        for try_email in ["admin@cyberguard.enterprise", "admin@cyberguard.io"]:
            user_res = await session.execute(
                select(User).where(User.email == try_email)
            )
            admin = user_res.scalars().first()
            if admin:
                break
        if not admin:
            # Last resort: any admin-role user
            user_res = await session.execute(
                select(User).where(User.role == "admin")
            )
            admin = user_res.scalars().first()
        if not admin:
            print("[FAIL] No admin user found in database")
            return False
        org_id = admin.organization_id
        admin_token = create_access_token(str(admin.id), role=admin.role)
        print(f"[1] Admin token generated for: {admin.email} (Org ID: {org_id})")

    # 2. Create enrollment token directly in DB
    raw_token = f"cg-enroll-verify-{secrets.token_hex(8)}"
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=15)
    async with AsyncSessionLocal() as session:
        enroll_entry = EnrollmentToken(
            organization_id=org_id,
            token_hash=token_hash,
            created_by=admin.id,
            expires_at=expires_at,
            is_used=False,
        )
        session.add(enroll_entry)
        await session.commit()
        print(f"[2] Created enrollment token: {raw_token[:25]}...  (expires in 15 min)")

    # 3. Test all API flows through ASGI transport (no external server needed)
    transport = ASGITransport(app=app)
    endpoint_id = None
    agent_auth_token = None

    async with httpx.AsyncClient(transport=transport, base_url="http://test", timeout=30.0) as client:

        # -- Health check
        r = await client.get("/health")
        assert r.status_code == 200, f"Health check failed: {r.status_code}"
        print(f"[3] Health check: {r.json()}")

        # -- Enrollment token generate via API
        enroll_resp = await client.post(
            "/api/v1/endpoints/enrollment/generate",
            json={"name": "API-Generated Test Device"},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert enroll_resp.status_code == 200, f"Enrollment generate failed: {enroll_resp.text}"
        enroll_data = enroll_resp.json()
        api_token = enroll_data["token"]
        print(f"[4] API-generated enrollment token: {api_token[:25]}...")
        print(f"    Install command snippet: {enroll_data['install_command'][:80]}...")

        # -- Agent registration with the DB-seeded token (simulates agent.py --once)
        hostname = socket.gethostname()
        os_info = f"{platform.system()} {platform.release()}"
        device_guid = "verify-guid-" + secrets.token_hex(6)

        reg_payload = {
            "hostname": hostname,
            "ip_address": "127.0.0.1",
            "os_name": os_info,
            "registration_token": raw_token,
            "device_id": device_guid,
        }
        reg_resp = await client.post("/api/v1/endpoints/agent/register", json=reg_payload)
        assert reg_resp.status_code == 200, f"Registration failed: {reg_resp.text}"
        reg_data = reg_resp.json()
        endpoint_id = reg_data["endpoint_id"]
        agent_auth_token = reg_data["agent_auth_token"]
        print(f"[5] Device registered! Endpoint ID={endpoint_id}, Auth Token={agent_auth_token[:16]}...")

        # -- Heartbeat with real telemetry fields
        hb_payload = {
            "status": "Online",
            "risk_score": 10.0,
            "defender_status": "Active & Real-Time Protection Enabled",
            "firewall_status": "Enabled (Domain, Private, Public Profiles Active)",
            "cpu_percent": 18.3,
            "memory_percent": 44.7,
            "memory_mb": 8192,
        }
        hb_resp = await client.post(
            f"/api/v1/endpoints/agent/heartbeat/{endpoint_id}",
            json=hb_payload,
            headers={"X-Agent-Auth-Token": agent_auth_token},
        )
        assert hb_resp.status_code == 200, f"Heartbeat failed: {hb_resp.text}"
        print(f"[6] Heartbeat accepted: {hb_resp.json()}")

        # -- Heartbeat with wrong token should fail (401/403)
        hb_bad = await client.post(
            f"/api/v1/endpoints/agent/heartbeat/{endpoint_id}",
            json=hb_payload,
            headers={"X-Agent-Auth-Token": "completely-wrong-token"},
        )
        assert hb_bad.status_code in (401, 403), f"Expected 401 or 403, got {hb_bad.status_code}"
        print(f"[7] Bad auth token correctly rejected ({hb_bad.status_code}) ✓")

        # -- Endpoint list shows registered device
        list_resp = await client.get(
            "/api/v1/endpoints/",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert list_resp.status_code == 200
        endpoints_data = list_resp.json()
        our_ep = next((e for e in endpoints_data if e["id"] == endpoint_id), None)
        assert our_ep is not None, "Endpoint not found in listing"
        print(f"[8] Fleet listing: {len(endpoints_data)} endpoint(s) found")
        print(f"    Hostname:  {our_ep['hostname']}")
        print(f"    Status:    {our_ep['status']}")
        print(f"    Defender:  {our_ep['defender_status']}")
        print(f"    CPU:       {our_ep['cpu_percent']}%")
        print(f"    RAM:       {our_ep['memory_percent']}%")
        print(f"    Device ID: {our_ep['device_id']}")

        # -- Overview stats
        stats_resp = await client.get(
            "/api/v1/endpoints/overview-stats",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert stats_resp.status_code == 200
        stats = stats_resp.json()
        print(f"[9] Fleet stats: total={stats['total_endpoints']}, online={stats['online_endpoints']}, health={stats['system_health_pct']}%")
        assert stats["total_endpoints"] >= 1
        assert stats["online_endpoints"] >= 1

        # -- Revoke endpoint
        revoke_resp = await client.post(
            f"/api/v1/endpoints/{endpoint_id}/revoke",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert revoke_resp.status_code == 200
        print(f"[10] Endpoint revoked successfully ✓")

        # -- Post-revoke heartbeat should be blocked
        hb_revoked = await client.post(
            f"/api/v1/endpoints/agent/heartbeat/{endpoint_id}",
            json=hb_payload,
            headers={"X-Agent-Auth-Token": agent_auth_token},
        )
        assert hb_revoked.status_code == 403, f"Expected 403 after revoke, got {hb_revoked.status_code}"
        print("[11] Post-revocation heartbeat correctly blocked (403 Forbidden) ✓")

    # -- Cleanup test records so production DB stays pristine
    async with AsyncSessionLocal() as session:
        ep_obj = await session.get(Endpoint, endpoint_id)
        if ep_obj:
            await session.delete(ep_obj)
        tok_res = await session.execute(
            select(EnrollmentToken).where(EnrollmentToken.token_hash == token_hash)
        )
        tok_obj = tok_res.scalars().first()
        if tok_obj:
            await session.delete(tok_obj)
        # Also delete API-generated test token
        api_hash = hashlib.sha256(api_token.encode()).hexdigest()
        api_tok_res = await session.execute(
            select(EnrollmentToken).where(EnrollmentToken.token_hash == api_hash)
        )
        api_tok_obj = api_tok_res.scalars().first()
        if api_tok_obj:
            await session.delete(api_tok_obj)
        await session.commit()
    print("[12] Test records cleaned up — production DB unmodified ✓")

    print()
    print("=" * 60)
    print("ALL 12 ENROLLMENT & TELEMETRY CHECKS PASSED SUCCESSFULLY!")
    print("=" * 60)
    return True


if __name__ == "__main__":
    success = asyncio.run(verify_enrollment())
    sys.exit(0 if success else 1)
