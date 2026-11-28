from fastapi import APIRouter
from app.api.v1 import (
    auth, dashboard, scanners, vulnerabilities, threat_intel,
    malware, phishing, endpoints, logs, incidents,
    ai_assistant, reports, admin, network, integrations,
    notifications, settings, threat_hunting, asm, soar, scheduler,
    backups, setup, ws,
    # Phase 6
    network_defense, zero_trust, attack_path, unified_incidents,
    # Phase 7 & 8 Cloud & Developer API
    developer, webhooks, public_api,
    # Phase 9 — EDR Advanced (8-module extension)
    edr_advanced,
)

api_router = APIRouter()

api_router.include_router(auth.router, prefix="/auth", tags=["Authentication & MFA"])
api_router.include_router(dashboard.router, prefix="/dashboard", tags=["Security Dashboard"])
api_router.include_router(scanners.router, prefix="/scanners", tags=["Security Scanners & Assets"])
api_router.include_router(vulnerabilities.router, prefix="/vulnerabilities", tags=["Vulnerability Management"])
api_router.include_router(threat_intel.router, prefix="/threat-intel", tags=["Threat Intelligence"])
api_router.include_router(malware.router, prefix="/malware", tags=["Malware Analysis Lab"])
api_router.include_router(phishing.router, prefix="/phishing", tags=["Phishing Detector"])
api_router.include_router(endpoints.router, prefix="/endpoints", tags=["Windows Protection & Endpoints"])
api_router.include_router(network.router, prefix="/network", tags=["Network Security Monitor"])
api_router.include_router(logs.router, prefix="/logs", tags=["Log Analyzer"])
api_router.include_router(incidents.router, prefix="/incidents", tags=["Incident Response Center"])
api_router.include_router(ai_assistant.router, prefix="/ai-assistant", tags=["AI Security Assistant"])
api_router.include_router(reports.router, prefix="/reports", tags=["Security Reporting"])
api_router.include_router(integrations.router, prefix="/integrations", tags=["Integrations & Feeds"])
api_router.include_router(notifications.router, prefix="/notifications", tags=["Notification Center"])
api_router.include_router(settings.router, prefix="/settings", tags=["Platform Settings"])
api_router.include_router(admin.router, prefix="/admin", tags=["Administration & Health"])
# Phase 3 Advanced Security Intelligence
api_router.include_router(threat_hunting.router, prefix="/threat-hunting", tags=["Advanced Threat Hunting"])
api_router.include_router(asm.router, prefix="/asm", tags=["Attack Surface Management"])
api_router.include_router(soar.router, prefix="/soar", tags=["Automated Response Engine (SOAR)"])
api_router.include_router(scheduler.router, prefix="/scheduler", tags=["Background Monitoring Scheduler"])
api_router.include_router(backups.router, prefix="/backups", tags=["Backup & Disaster Recovery"])
api_router.include_router(setup.router, prefix="/setup", tags=["Installation & Setup Wizard"])
api_router.include_router(ws.router, tags=["Real-Time Streaming"])
# Phase 6 Advanced Network Defense & Zero Trust
api_router.include_router(network_defense.router, prefix="/network-defense", tags=["Network Intrusion Detection (NIDS)"])
api_router.include_router(zero_trust.router, prefix="/zero-trust", tags=["Zero Trust Security Engine"])
api_router.include_router(attack_path.router, prefix="/attack-path", tags=["Attack Path Analysis"])
api_router.include_router(unified_incidents.router, prefix="/unified-incidents", tags=["Unified Incident Correlation"])
# Phase 7 & 8 External Developer API, Webhooks & Public Services
api_router.include_router(developer.router, prefix="/developer", tags=["Developer Portal & API Keys"])
api_router.include_router(webhooks.router, prefix="/webhooks", tags=["Outbound Webhooks Engine"])
api_router.include_router(public_api.router, prefix="/public", tags=["Public External SOC API"])
# Phase 9 — EDR Advanced 8-Module Extension
api_router.include_router(edr_advanced.router, prefix="/endpoints", tags=["EDR Advanced (Terminal, YARA, MITRE, Memory, Defender, Playbooks, CVE)"])


