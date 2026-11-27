"""
Threat Intelligence IOC Enrichment Service – Phase 4
Performs real external lookups when API keys are configured.
Returns NOT_CONFIGURED when keys are absent; never fabricates results.
"""
import httpx
import logging
from typing import Dict, Any

logger = logging.getLogger("CyberGuard")

_TIMEOUT = 6.0


async def enrich_ip_ioc(value: str, api_key: str = "") -> Dict[str, Any]:
    """
    Enrich an IP address indicator using AbuseIPDB.
    Returns real data when api_key is provided; NOT_CONFIGURED otherwise.
    """
    if not api_key or api_key.strip() == "":
        return {
            "status": "NOT_CONFIGURED",
            "note": "AbuseIPDB API key not configured. Set ABUSEIPDB_API_KEY env var or configure the AbuseIPDB integration.",
            "value": value,
        }
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            resp = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": value, "maxAgeInDays": "90", "verbose": True},
                headers={"Key": api_key, "Accept": "application/json"},
            )
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            return {
                "status": "ENRICHED",
                "source": "AbuseIPDB",
                "value": value,
                "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                "country_code": data.get("countryCode", ""),
                "isp": data.get("isp", ""),
                "total_reports": data.get("totalReports", 0),
                "last_reported_at": data.get("lastReportedAt", ""),
                "is_tor": data.get("isTor", False),
            }
        elif resp.status_code == 401:
            return {"status": "INVALID_KEY", "note": "AbuseIPDB rejected the API key (HTTP 401).", "value": value}
        else:
            return {"status": "API_ERROR", "note": f"AbuseIPDB returned HTTP {resp.status_code}.", "value": value}
    except httpx.TimeoutException:
        return {"status": "TIMEOUT", "note": "AbuseIPDB request timed out.", "value": value}
    except Exception as e:
        logger.error(f"AbuseIPDB enrichment error for {value}: {e}")
        return {"status": "ERROR", "note": str(e), "value": value}


async def enrich_hash_ioc(value: str, api_key: str = "") -> Dict[str, Any]:
    """
    Enrich a file hash indicator using VirusTotal.
    Returns real data when api_key is provided; NOT_CONFIGURED otherwise.
    """
    if not api_key or api_key.strip() == "":
        return {
            "status": "NOT_CONFIGURED",
            "note": "VirusTotal API key not configured. Set VIRUSTOTAL_API_KEY env var or configure the VirusTotal integration.",
            "value": value,
        }
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            resp = await client.get(
                f"https://www.virustotal.com/api/v3/files/{value}",
                headers={"x-apikey": api_key},
            )
        if resp.status_code == 200:
            data = resp.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            total = sum(stats.values()) if stats else 0
            malicious = stats.get("malicious", 0)
            return {
                "status": "ENRICHED",
                "source": "VirusTotal",
                "value": value,
                "detection_ratio": f"{malicious}/{total}" if total > 0 else "0/0",
                "malicious_count": malicious,
                "type_description": data.get("type_description", ""),
                "meaningful_name": data.get("meaningful_name", ""),
                "last_analysis_date": data.get("last_analysis_date", ""),
                "reputation": data.get("reputation", 0),
            }
        elif resp.status_code == 404:
            return {"status": "NOT_FOUND", "note": "Hash not found in VirusTotal database.", "value": value}
        elif resp.status_code == 401:
            return {"status": "INVALID_KEY", "note": "VirusTotal rejected the API key (HTTP 401).", "value": value}
        elif resp.status_code == 429:
            return {"status": "RATE_LIMITED", "note": "VirusTotal rate limit reached. Try again later.", "value": value}
        else:
            return {"status": "API_ERROR", "note": f"VirusTotal returned HTTP {resp.status_code}.", "value": value}
    except httpx.TimeoutException:
        return {"status": "TIMEOUT", "note": "VirusTotal request timed out.", "value": value}
    except Exception as e:
        logger.error(f"VirusTotal enrichment error for {value}: {e}")
        return {"status": "ERROR", "note": str(e), "value": value}


async def enrich_domain_ioc(value: str) -> Dict[str, Any]:
    """
    Basic domain enrichment using public DNS TXT record lookups (SPF/DMARC).
    No API key required.
    """
    import asyncio
    result: Dict[str, Any] = {"status": "ENRICHED", "source": "DNS-TXT", "value": value}
    try:
        import socket
        # Simple DNS check
        try:
            ip = socket.gethostbyname(value)
            result["resolved_ip"] = ip
        except socket.gaierror:
            result["resolved_ip"] = None
            result["resolution_status"] = "NXDOMAIN or unresolvable"

        # Try to fetch SPF/DMARC via DNS-over-HTTPS (Cloudflare)
        async with httpx.AsyncClient(timeout=4.0) as client:
            dmarc_resp = await client.get(
                "https://cloudflare-dns.com/dns-query",
                params={"name": f"_dmarc.{value}", "type": "TXT"},
                headers={"Accept": "application/dns-json"},
            )
            if dmarc_resp.status_code == 200:
                answers = dmarc_resp.json().get("Answer", [])
                result["dmarc"] = [a.get("data", "") for a in answers] if answers else ["Not configured"]
            spf_resp = await client.get(
                "https://cloudflare-dns.com/dns-query",
                params={"name": value, "type": "TXT"},
                headers={"Accept": "application/dns-json"},
            )
            if spf_resp.status_code == 200:
                answers = spf_resp.json().get("Answer", [])
                spf_records = [a.get("data", "") for a in answers if "v=spf1" in a.get("data", "")]
                result["spf"] = spf_records if spf_records else ["Not configured"]
    except Exception as e:
        result["status"] = "PARTIAL"
        result["note"] = f"DNS enrichment partially failed: {str(e)}"
    return result
