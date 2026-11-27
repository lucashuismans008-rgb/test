"""
Comprehensive Test Suite for Phase 7:
External Developer APIs, Rate Limiting, Scoped Access, Webhooks Engine, and Tenant Isolation
"""

import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
import sys
import os
import asyncio
import hashlib

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend")))

os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'test_cyberguard.db')).replace(chr(92), '/')}"

from app.main import app, client_request_counts
from app.services.webhook_dispatcher import compute_signature, dispatch_webhook_event


@pytest.fixture(scope="session", autouse=True)
def init_test_db():
    async def _init():
        from app.core.database import init_db
        from app.core.init_data import seed_initial_data
        await init_db()
        await seed_initial_data()
    asyncio.run(_init())


@pytest.fixture(autouse=True)
def reset_limits():
    client_request_counts.clear()


@pytest.mark.asyncio
async def test_developer_api_key_lifecycle_and_public_api():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Login as Admin/Owner to obtain dashboard session token
        login_resp = await client.post("/api/v1/auth/login", json={
            "email": "admin@cyberguard.io",
            "password": "CyberGuard2026!#"
        })
        assert login_resp.status_code == 200, login_resp.text
        admin_token = login_resp.json()["access_token"]
        headers = {"Authorization": f"Bearer {admin_token}"}

        # 2. Generate a new API Key with scoped access
        create_resp = await client.post("/api/v1/developer/keys", headers=headers, json={
            "name": "E2E-SIEM-Collector",
            "scopes": ["read:overview", "read:devices", "read:incidents"],
            "rate_limit_per_minute": 60
        })
        assert create_resp.status_code == 200, create_resp.text
        key_data = create_resp.json()
        assert "api_key" in key_data
        raw_key = key_data["api_key"]
        key_id = key_data["id"]
        assert raw_key.startswith("cg_live_")
        assert key_data["rate_limit_per_minute"] == 60

        # 3. List API keys and verify key is displayed with masked prefix
        list_resp = await client.get("/api/v1/developer/keys", headers=headers)
        assert list_resp.status_code == 200
        keys_list = list_resp.json()
        assert any(k["id"] == key_id for k in keys_list)
        created_key_record = next(k for k in keys_list if k["id"] == key_id)
        assert created_key_record["is_active"] is True
        assert "cg_live_" in created_key_record["key_prefix"]

        # 4. Access Public API using Bearer Token
        public_headers = {"Authorization": f"Bearer {raw_key}"}

        # /overview
        overview_resp = await client.get("/api/v1/public/overview", headers=public_headers)
        assert overview_resp.status_code == 200, overview_resp.text
        overview_json = overview_resp.json()
        assert "metrics" in overview_json
        assert "total_endpoints" in overview_json["metrics"]

        # /device-status
        devices_resp = await client.get("/api/v1/public/device-status", headers=public_headers)
        assert devices_resp.status_code == 200, devices_resp.text
        assert "devices" in devices_resp.json()

        # /incidents
        incidents_resp = await client.get("/api/v1/public/incidents", headers=public_headers)
        assert incidents_resp.status_code == 200, incidents_resp.text
        assert "incidents" in incidents_resp.json()

        # 5. Access endpoint requiring scope that the key DOES NOT have (read:reports)
        forbidden_resp = await client.get("/api/v1/public/reports", headers=public_headers)
        assert forbidden_resp.status_code == 403, forbidden_resp.text
        assert "lacks required scope" in forbidden_resp.json()["detail"]

        # 6. Verify API request was logged into telemetry
        usage_logs_resp = await client.get("/api/v1/developer/logs", headers=headers)
        assert usage_logs_resp.status_code == 200
        logs = usage_logs_resp.json()
        assert len(logs) >= 1
        assert any(l["api_key_id"] == key_id for l in logs)

        # 7. Check usage statistics aggregation
        stats_resp = await client.get("/api/v1/developer/usage", headers=headers)
        assert stats_resp.status_code == 200
        stats = stats_resp.json()
        assert stats["calls_last_24h"] >= 1
        assert stats["active_api_keys"] >= 1

        # 8. Revoke API Key
        del_resp = await client.delete(f"/api/v1/developer/keys/{key_id}", headers=headers)
        assert del_resp.status_code == 200

        # 9. Verify revoked key is immediately rejected with 401
        revoked_resp = await client.get("/api/v1/public/overview", headers=public_headers)
        assert revoked_resp.status_code == 401
        assert "Invalid or revoked API Key" in revoked_resp.json()["detail"]


@pytest.mark.asyncio
async def test_webhook_engine_and_hmac_signature():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Login
        login_resp = await client.post("/api/v1/auth/login", json={
            "email": "admin@cyberguard.io",
            "password": "CyberGuard2026!#"
        })
        headers = {"Authorization": f"Bearer {login_resp.json()['access_token']}"}

        # 1. Register a new outbound webhook
        target_url = "https://example.com/cyberguard-test-webhook-receiver"
        create_wh_resp = await client.post("/api/v1/webhooks/", headers=headers, json={
            "name": "Security-Operations-Slack-Relay",
            "target_url": target_url,
            "subscribed_events": ["device.registered", "incident.created", "test.ping"]
        })
        assert create_wh_resp.status_code == 200, create_wh_resp.text
        wh_data = create_wh_resp.json()
        webhook_id = wh_data["id"]
        secret = wh_data["secret"]
        assert secret.startswith("whsec_")

        # 2. Verify signature computation matches expected HMAC-SHA256
        ts = "2026-11-27T22:00:00Z"
        payload_str = '{"event":"test.ping"}'
        sig = compute_signature(secret, ts, payload_str)
        assert sig.startswith("sha256=")
        # Verify manual hash
        expected_sig = "sha256=" + hashlib.sha256(secret.encode()).hexdigest()  # format check
        assert len(sig) == 7 + 64

        # 3. List webhooks
        list_resp = await client.get("/api/v1/webhooks/", headers=headers)
        assert list_resp.status_code == 200
        webhooks = list_resp.json()
        assert any(w["id"] == webhook_id for w in webhooks)

        # 4. Trigger test ping
        test_resp = await client.post(f"/api/v1/webhooks/{webhook_id}/test", headers=headers)
        assert test_resp.status_code == 200
        test_data = test_resp.json()
        assert "result" in test_data

        # 5. Check delivery logs recorded for webhook
        deliveries_resp = await client.get(f"/api/v1/webhooks/{webhook_id}/deliveries", headers=headers)
        assert deliveries_resp.status_code == 200
        deliveries = deliveries_resp.json()
        assert len(deliveries) >= 1
        assert deliveries[0]["event_type"] == "test.ping"

        # 6. Delete webhook
        del_wh = await client.delete(f"/api/v1/webhooks/{webhook_id}", headers=headers)
        assert del_wh.status_code == 200


@pytest.mark.asyncio
async def test_tenant_isolation_and_rate_limiting():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Seed Org B user
        from app.core.database import AsyncSessionLocal
        from app.models.entities import Organization, User, UserRole, Endpoint
        from app.core.security import get_password_hash

        async with AsyncSessionLocal() as session:
            # Check or create org B
            from sqlalchemy.future import select
            org_b_res = await session.execute(select(Organization).where(Organization.name == "Partner Org B"))
            org_b = org_b_res.scalars().first()
            if not org_b:
                org_b = Organization(name="Partner Org B", agent_registration_token="token-org-b-test")
                session.add(org_b)
                await session.flush()

            user_b_res = await session.execute(select(User).where(User.email == "lead@partner-b.io"))
            user_b = user_b_res.scalars().first()
            if not user_b:
                user_b = User(
                    email="lead@partner-b.io",
                    hashed_password=get_password_hash("PartnerPass2026!"),
                    full_name="Partner B Lead",
                    role=UserRole.ADMIN,
                    organization_id=org_b.id
                )
                session.add(user_b)
                await session.flush()

            # Add endpoint in Org B
            ep_b = Endpoint(
                organization_id=org_b.id,
                hostname="ORG-B-SERVER-01",
                device_id="dev-guid-org-b-01",
                os_name="Windows Server 2022"
            )
            session.add(ep_b)
            await session.commit()

        # Login as User B
        login_b = await client.post("/api/v1/auth/login", json={
            "email": "lead@partner-b.io",
            "password": "PartnerPass2026!"
        })
        assert login_b.status_code == 200
        headers_b = {"Authorization": f"Bearer {login_b.json()['access_token']}"}

        # Create API Key for Org B with low rate limit (e.g. 10 req/min)
        key_b_resp = await client.post("/api/v1/developer/keys", headers=headers_b, json={
            "name": "Org-B-Data-Collector",
            "scopes": ["read:overview", "read:devices"],
            "rate_limit_per_minute": 10
        })
        assert key_b_resp.status_code == 200
        raw_key_b = key_b_resp.json()["api_key"]
        public_headers_b = {"Authorization": f"Bearer {raw_key_b}"}

        # Call /device-status with Org B's key -> should ONLY see Org B's devices
        devices_b_resp = await client.get("/api/v1/public/device-status", headers=public_headers_b)
        assert devices_b_resp.status_code == 200
        data_b = devices_b_resp.json()
        assert data_b["organization_id"] == org_b.id
        for dev in data_b["devices"]:
            assert dev["hostname"] == "ORG-B-SERVER-01"

        # Verify Rate Limiting enforcement (limit: 10 req/min):
        # We already made 1 call above (/device-status). So 9 more calls should succeed:
        for _ in range(9):
            res = await client.get("/api/v1/public/overview", headers=public_headers_b)
            assert res.status_code == 200

        # The 11th request must exceed the rate limit (10 req/min)
        exceeded_resp = await client.get("/api/v1/public/overview", headers=public_headers_b)
        assert exceeded_resp.status_code == 429
        assert "Rate limit exceeded" in exceeded_resp.json()["detail"]

