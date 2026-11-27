from fastapi import APIRouter, Depends, HTTPException, Body, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import Dict, Any, List
import httpx
from datetime import datetime, timezone

from app.core.database import get_db
from app.core.config import settings
from app.api.deps import get_current_user
from app.core.crypto import encrypt_secret, decrypt_secret, mask_secret
from app.models.entities import User, Organization, AuditLog

def utc_now():
    return datetime.now(timezone.utc)

router = APIRouter()

INTEGRATION_DEFS = [
    {
        "id": "abuseipdb",
        "name": "AbuseIPDB Threat Feed",
        "category": "Threat Intelligence",
        "desc": "Live IP reputation and malicious abuse report synchronization.",
        "docs_url": "https://www.abuseipdb.com/api"
    },
    {
        "id": "virustotal",
        "name": "VirusTotal Public API",
        "category": "Malware & Hash Intelligence",
        "desc": "Hash verification, reputation checks, and multi-engine antivirus cross-checks.",
        "docs_url": "https://developers.virustotal.com/reference/overview"
    },
    {
        "id": "nist_nvd",
        "name": "NIST National Vulnerability Database (NVD)",
        "category": "CVE Intelligence",
        "desc": "Official CVSS scoring and vulnerable software CPE correlation.",
        "docs_url": "https://nvd.nist.gov/developers/vulnerabilities"
    },
    {
        "id": "alienvault",
        "name": "AlienVault OTX",
        "category": "Community IOCs",
        "desc": "Open threat exchange pulses and adversary tracking.",
        "docs_url": "https://otx.alienvault.com/api"
    },
    {
        "id": "sentinel",
        "name": "Microsoft Sentinel / SIEM Forwarder",
        "category": "SIEM & Log Collector",
        "desc": "Syslog RFC 5424 and JSON security event streaming into enterprise SIEM.",
        "docs_url": "https://learn.microsoft.com/azure/sentinel"
    },
    {
        "id": "webhook",
        "name": "Webhook & Slack / Teams Relay",
        "category": "Notification Relay",
        "desc": "Instant high-priority notification broadcast for critical incidents.",
        "docs_url": ""
    }
]

@router.get("/")
async def list_integrations(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    org_res = await db.execute(select(Organization).where(Organization.id == current_user.organization_id))
    org = org_res.scalars().first()
    org_configs = (org.api_integrations or {}) if org else {}

    results = []
    for item in INTEGRATION_DEFS:
        cfg = org_configs.get(item["id"], {})
        has_key = bool(cfg.get("api_key") or cfg.get("webhook_url"))
        
        # Check global env fallback
        if item["id"] == "abuseipdb" and settings.ABUSEIPDB_API_KEY:
            has_key = True
        elif item["id"] == "virustotal" and settings.VIRUSTOTAL_API_KEY:
            has_key = True
        elif item["id"] == "nist_nvd":
            has_key = True  # Public NVD 2.0 API is always enabled by default

        status_text = "Connected" if has_key else "Not Configured"
        results.append({
            "id": item["id"],
            "name": item["name"],
            "category": item["category"],
            "desc": item["desc"],
            "status": status_text,
            "is_configured": has_key,
            "masked_key": mask_secret(cfg.get("api_key", "")),
            "last_tested": cfg.get("last_tested"),
            "test_result": cfg.get("test_result")
        })
    return results

@router.post("/{integration_id}/configure")
async def configure_integration(
    integration_id: str,
    payload: Dict[str, Any] = Body(...),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    valid_ids = [item["id"] for item in INTEGRATION_DEFS]
    if integration_id not in valid_ids:
        raise HTTPException(status_code=404, detail="Integration not supported")

    org_res = await db.execute(select(Organization).where(Organization.id == current_user.organization_id))
    org = org_res.scalars().first()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")

    configs = dict(org.api_integrations or {})
    raw_key = payload.get("api_key", "").strip()
    raw_webhook = payload.get("webhook_url", "").strip()
    configs[integration_id] = {
        "api_key": encrypt_secret(raw_key) if raw_key else "",
        "webhook_url": raw_webhook,
        "updated_at": utc_now().isoformat()
    }
    org.api_integrations = configs

    audit = AuditLog(
        organization_id=org.id,
        user_email=current_user.email,
        action="INTEGRATION_CONFIGURED",
        resource_type="Integration",
        resource_id=integration_id,
        details=f"Configured integration {integration_id}"
    )
    db.add(audit)
    await db.commit()

    return {"success": True, "integration_id": integration_id, "message": "Integration updated successfully"}

@router.post("/{integration_id}/test")
async def test_integration(
    integration_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    org_res = await db.execute(select(Organization).where(Organization.id == current_user.organization_id))
    org = org_res.scalars().first()
    configs = (org.api_integrations or {}) if org else {}
    cfg = configs.get(integration_id, {})
    stored_key = cfg.get("api_key")
    api_key = decrypt_secret(stored_key) if stored_key else getattr(settings, f"{integration_id.upper()}_API_KEY", "")

    if integration_id == "nist_nvd":
        # Test NVD endpoint
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                res = await client.get("https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1")
                is_ok = res.status_code == 200
                msg = "NVD API reachable and responding" if is_ok else f"NVD returned status {res.status_code}"
                return {"success": is_ok, "status": "Connected" if is_ok else "Degraded", "message": msg}
        except Exception as e:
            return {"success": False, "status": "Unreachable", "message": f"NVD test connection failed: {str(e)}"}

    if not api_key and not cfg.get("webhook_url"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Integration '{integration_id}' is not configured with an API key."
        )

    # Perform real API connectivity test per integration type
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            if integration_id == "abuseipdb":
                r = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": "8.8.8.8", "maxAgeInDays": "90"},
                    headers={"Key": api_key, "Accept": "application/json"}
                )
                if r.status_code == 200:
                    return {"success": True, "status": "Connected", "message": "AbuseIPDB API key valid — query returned successfully."}
                elif r.status_code == 401:
                    return {"success": False, "status": "Invalid Key", "message": "AbuseIPDB rejected API key (HTTP 401 Unauthorized)."}
                else:
                    return {"success": False, "status": f"HTTP {r.status_code}", "message": f"AbuseIPDB returned unexpected status {r.status_code}."}

            elif integration_id == "virustotal":
                r = await client.get(
                    "https://www.virustotal.com/api/v3/files/e3b0c44298fc1c149afbf4c8996fb924",
                    headers={"x-apikey": api_key}
                )
                if r.status_code in (200, 404):
                    return {"success": True, "status": "Connected", "message": "VirusTotal API key accepted — API endpoint responding."}
                elif r.status_code == 401:
                    return {"success": False, "status": "Invalid Key", "message": "VirusTotal rejected API key (HTTP 401 Unauthorized)."}
                else:
                    return {"success": False, "status": f"HTTP {r.status_code}", "message": f"VirusTotal returned unexpected status {r.status_code}."}

            elif integration_id == "alienvault":
                r = await client.get(
                    "https://otx.alienvault.com/api/v1/user/me",
                    headers={"X-OTX-API-KEY": api_key}
                )
                if r.status_code == 200:
                    username = r.json().get("username", "unknown")
                    return {"success": True, "status": "Connected", "message": f"AlienVault OTX authenticated as user '{username}'."}
                elif r.status_code == 403:
                    return {"success": False, "status": "Invalid Key", "message": "AlienVault OTX rejected API key (HTTP 403 Forbidden)."}
                else:
                    return {"success": False, "status": f"HTTP {r.status_code}", "message": f"AlienVault OTX returned status {r.status_code}."}

            elif integration_id == "webhook":
                webhook_url = cfg.get("webhook_url", "")
                if not webhook_url:
                    raise HTTPException(status_code=400, detail="Webhook URL is not configured.")
                r = await client.post(webhook_url, json={"test": True, "source": "CyberGuard", "message": "CyberGuard webhook connectivity test."})
                if 200 <= r.status_code < 300:
                    return {"success": True, "status": "Connected", "message": f"Webhook delivery confirmed — HTTP {r.status_code}."}
                else:
                    return {"success": False, "status": f"HTTP {r.status_code}", "message": f"Webhook endpoint returned HTTP {r.status_code}."}

            elif integration_id == "sentinel":
                return {
                    "success": False,
                    "status": "Not Implemented",
                    "message": "Microsoft Sentinel SIEM connector requires Azure workspace credentials. Configure via Azure Log Analytics and test using the Azure Monitor API directly."
                }

            else:
                return {"success": False, "status": "Unknown", "message": f"No test method defined for integration '{integration_id}'."}

    except httpx.TimeoutException:
        return {"success": False, "status": "Timeout", "message": f"Connection to {integration_id} API timed out after 6 seconds."}
    except httpx.RequestError as e:
        return {"success": False, "status": "Unreachable", "message": f"Network error reaching {integration_id}: {str(e)}"}
