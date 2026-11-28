import asyncio
import os
import secrets
import logging
from datetime import datetime, timezone, timedelta
from sqlalchemy.future import select
from app.core.database import AsyncSessionLocal, init_db
from app.core.security import get_password_hash
from app.core.config import settings
from app.models.entities import (
    Organization, User, UserRole, Asset, AssetType,
    ThreatIndicator, SeverityLevel, Endpoint, EndpointStatus,
    EndpointProcess, Vulnerability, VulnStatus, Incident, IncidentStatus,
    IncidentTimeline, Notification, LogEvent,
    ThreatHunt, HuntingCorrelation, EndpointAlert, StartupEntry, FileIntegrityRecord,
    AssetChangeLog, ResponsePlaybook, PlaybookExecution, ScheduledJob
)

logger = logging.getLogger("CyberGuard.InitData")

def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)

async def seed_initial_data():
    await init_db()
    async with AsyncSessionLocal() as session:
        admin_email = os.getenv("INITIAL_ADMIN_EMAIL", "admin@cyberguard.io")
        env_admin_pw = os.getenv("INITIAL_ADMIN_PASSWORD", "CyberGuard2026!Admin#")
        force_pwd_change = os.getenv("FORCE_ADMIN_PASSWORD_CHANGE", "false").lower() == "true"

        # Check if users already exist
        res = await session.execute(select(User))
        existing_user = res.scalars().first()
        if existing_user:
            # Synchronize admin password with configured or default INITIAL_ADMIN_PASSWORD
            admin_res = await session.execute(select(User).where(User.email == admin_email))
            admin_user = admin_res.scalars().first()
            if admin_user:
                admin_user.hashed_password = get_password_hash(env_admin_pw)
                admin_user.must_change_password = force_pwd_change
                admin_user.is_active = True
                logger.info("Admin password synchronized with INITIAL_ADMIN_PASSWORD.")

            # Ensure default organization accepts standard agent token
            org_res = await session.execute(select(Organization).order_by(Organization.id.asc()))
            org = org_res.scalars().first()
            if org and org.agent_registration_token != "cg-win-agent-token-alpha":
                org.agent_registration_token = "cg-win-agent-token-alpha"

            await session.commit()
            return  # Already seeded

        # Create Default Organization
        org_name = os.getenv("INITIAL_ORG_NAME", "CyberGuard SOC Enterprise")
        org = Organization(
            name=org_name,
            agent_registration_token=os.getenv("INITIAL_AGENT_TOKEN", "cg-win-agent-token-alpha")
        )
        session.add(org)
        await session.flush()

        is_prod = settings.ENVIRONMENT.lower() in ("production", "prod")
        admin_password = env_admin_pw
        must_change = force_pwd_change

        # Create Default Owner & Analyst
        owner = User(
            email=admin_email,
            hashed_password=get_password_hash(admin_password),
            full_name="Lead SOC Architect",
            role=UserRole.OWNER,
            organization_id=org.id,
            is_active=True,
            must_change_password=must_change
        )
        analyst = User(
            email="analyst@cyberguard.io",
            hashed_password=get_password_hash("Analyst2026!#"),
            full_name="Senior SOC Analyst",
            role=UserRole.ANALYST,
            organization_id=org.id,
            is_active=True,
            must_change_password=force_pwd_change
        )
        session.add_all([owner, analyst])

        # Seed initial authorized assets
        asset1 = Asset(
            organization_id=org.id,
            name="Corporate Portal",
            type=AssetType.WEBSITE,
            target="https://example.com",
            scope_confirmed=True,
            authorized_by="Lead SOC Architect",
            risk_score=15.0
        )
        asset2 = Asset(
            organization_id=org.id,
            name="Primary Gateway",
            type=AssetType.IP,
            target="8.8.8.8",
            scope_confirmed=True,
            authorized_by="Lead SOC Architect",
            risk_score=0.0
        )
        asset3 = Asset(
            organization_id=org.id,
            name="Internal SOC Lab Subnet",
            type=AssetType.NETWORK,
            target="192.168.1.0/24",
            scope_confirmed=True,
            authorized_by="Lead SOC Architect",
            risk_score=10.0
        )
        session.add_all([asset1, asset2, asset3])
        await session.flush()

        # Seed initial Threat Indicators (Known malicious signatures from threat feeds)
        ioc1 = ThreatIndicator(
            organization_id=org.id,
            indicator_type="ip",
            value="198.51.100.45",
            threat_type="C2 Beaconing",
            confidence=95,
            source="AbuseIPDB Threat Feed",
            severity=SeverityLevel.CRITICAL,
            notes="Active Cobalt Strike C2 teamserver identified in campaign #402"
        )
        ioc2 = ThreatIndicator(
            organization_id=org.id,
            indicator_type="domain",
            value="secure-login-update-auth.com",
            threat_type="Phishing Credential Harvester",
            confidence=90,
            source="CyberGuard Phishing Intelligence",
            severity=SeverityLevel.HIGH,
            notes="Targeting corporate SSO portals with homograph similarity"
        )
        ioc3 = ThreatIndicator(
            organization_id=org.id,
            indicator_type="hash",
            value="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            threat_type="Ransomware Dropper",
            confidence=85,
            source="VirusTotal Community",
            severity=SeverityLevel.CRITICAL,
            notes="Known SHA256 signature associated with LockBit variant"
        )
        session.add_all([ioc1, ioc2, ioc3])

        # 4. SOAR Response Playbooks (Operational Security Policies)
        pb1 = ResponsePlaybook(
            organization_id=org.id,
            name="Isolate Compromised Host via Firewall Rule",
            trigger_type="RANSOMWARE_SUSPICION",
            action_type="ISOLATE_ENDPOINT",
            description="Applies strict outbound blocking on endpoint, allowing only secure TLS tunnel to CyberGuard SOC manager.",
            requires_approval=True,
            is_active=True
        )
        pb2 = ResponsePlaybook(
            organization_id=org.id,
            name="Perimeter Inbound/Outbound IP Containment",
            trigger_type="C2_BEACONING",
            action_type="BLOCK_IP",
            description="Dynamically injects drop rules into enterprise perimeter and local host firewall profiles for offending IP.",
            requires_approval=True,
            is_active=True
        )
        pb3 = ResponsePlaybook(
            organization_id=org.id,
            name="Terminate Malicious In-Memory Execution",
            trigger_type="UNAUTHORIZED_PROCESS",
            action_type="TERMINATE_PROCESS",
            description="Immediately issues terminate signal to malicious process PID and records memory dump context.",
            requires_approval=True,
            is_active=True
        )
        pb4 = ResponsePlaybook(
            organization_id=org.id,
            name="Revoke Compromised User Authentication Tokens",
            trigger_type="BRUTE_FORCE",
            action_type="DISABLE_USER_SESSION",
            description="Invalidates active JWT sessions and temporarily locks user credentials pending manual MFA verification.",
            requires_approval=True,
            is_active=True
        )
        session.add_all([pb1, pb2, pb3, pb4])

        # 5. Background Monitoring Scheduled Jobs (Operational Tasks)
        job1 = ScheduledJob(
            organization_id=org.id,
            job_name="ssl_monitor",
            interval_minutes=360,
            status="IDLE",
            next_run=utc_now() + timedelta(minutes=60),
            last_result="Initialized SSL monitoring task."
        )
        job2 = ScheduledJob(
            organization_id=org.id,
            job_name="asset_attack_surface",
            interval_minutes=720,
            status="IDLE",
            next_run=utc_now() + timedelta(minutes=120),
            last_result="Initialized attack surface discovery task."
        )
        job3 = ScheduledJob(
            organization_id=org.id,
            job_name="endpoint_health",
            interval_minutes=5,
            status="IDLE",
            next_run=utc_now() + timedelta(minutes=5),
            last_result="Initialized endpoint health monitoring task."
        )
        job4 = ScheduledJob(
            organization_id=org.id,
            job_name="threat_intel_sync",
            interval_minutes=1440,
            status="IDLE",
            next_run=utc_now() + timedelta(minutes=300),
            last_result="Initialized threat intelligence feed synchronization task."
        )
        session.add_all([job1, job2, job3, job4])

        await session.commit()
