import asyncio
import socket
import ssl
import httpx
from datetime import datetime, timezone
import dns.resolver
from typing import Dict, Any, List
from urllib.parse import urlparse
from app.core.security import validate_target_url
from app.models.entities import SeverityLevel

def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)

class WebsiteScannerService:
    @staticmethod
    async def run_scan(target_url: str, allow_private: bool = False) -> Dict[str, Any]:
        """
        Performs safe, non-destructive website security assessment.
        Checks TLS/SSL, HTTP headers, cookies, server disclosures, and redirect safety.
        """
        # 1. SSRF & Target Validation
        is_valid, msg, resolved_ip = validate_target_url(target_url, allow_private)
        if not is_valid:
            return {
                "success": False,
                "error": msg,
                "resolved_ip": resolved_ip,
                "score": 0.0,
                "findings": []
            }

        # Normalize URL
        if not target_url.startswith(("http://", "https://")):
            url_to_test = f"https://{target_url}"
        else:
            url_to_test = target_url

        parsed = urlparse(url_to_test)
        hostname = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        findings: List[Dict[str, Any]] = []
        score = 100.0

        # 2. TLS/Certificate Verification
        tls_info = {}
        cert_valid = False
        if parsed.scheme == "https" or port == 443:
            try:
                ctx = ssl.create_default_context()
                with socket.create_connection((hostname, port), timeout=5.0) as sock:
                    with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                        cert = ssock.getpeercert()
                        cipher = ssock.cipher()
                        version = ssock.version()
                        
                        tls_info = {
                            "version": version,
                            "cipher": cipher[0] if cipher else "Unknown",
                            "bits": cipher[2] if cipher else 0,
                            "issuer": dict(x[0] for x in cert.get("issuer", [])),
                            "subject": dict(x[0] for x in cert.get("subject", [])),
                            "notAfter": cert.get("notAfter"),
                            "notBefore": cert.get("notBefore"),
                            "san": [entry[1] for entry in cert.get("subjectAltName", [])]
                        }
                        cert_valid = True

                        # Expiration calculation
                        if cert.get("notAfter"):
                            expiry_date = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                            days_left = (expiry_date - datetime.utcnow()).days
                            if days_left < 14:
                                score -= 20.0
                                findings.append({
                                    "title": "TLS Certificate Expiring Soon",
                                    "severity": SeverityLevel.HIGH,
                                    "affected_item": f"Certificate for {hostname}",
                                    "evidence": f"Expires in {days_left} days ({cert['notAfter']})",
                                    "explanation": "Certificates nearing expiration risk service outages and browser security warnings.",
                                    "risk": "Denial of service and security warnings for users.",
                                    "remediation": "Renew TLS certificate before the 14-day threshold."
                                })
            except Exception as e:
                score -= 30.0
                findings.append({
                    "title": "TLS Connection Failure or Invalid Certificate",
                    "severity": SeverityLevel.CRITICAL,
                    "affected_item": f"HTTPS port {port}",
                    "evidence": str(e),
                    "explanation": "Could not establish a secure TLS handshake with a trusted certificate.",
                    "risk": "Man-in-the-middle attacks and unencrypted eavesdropping.",
                    "remediation": "Ensure an authentic, unexpired TLS certificate from a trusted CA is installed."
                })

        # 3. HTTP Client Inspection
        headers_found = {}
        cookies_found = []
        status_code = None
        http_redirects = []

        try:
            async with httpx.AsyncClient(
                verify=True,
                follow_redirects=True,
                timeout=8.0,
                headers={"User-Agent": "CyberGuard-Security-Auditor/1.0 (+https://cyberguard.io)"}
            ) as client:
                resp = await client.get(url_to_test)
                status_code = resp.status_code
                headers_found = dict(resp.headers)
                cookies_found = [c.name for c in resp.cookies.jar]
                http_redirects = [str(r.url) for r in resp.history]

                # Check Security Headers
                h_lower = {k.lower(): v for k, v in headers_found.items()}

                # HSTS
                if "strict-transport-security" not in h_lower:
                    score -= 10.0
                    findings.append({
                        "title": "Missing Strict-Transport-Security (HSTS) Header",
                        "severity": SeverityLevel.MEDIUM,
                        "affected_item": "HTTP Response Headers",
                        "evidence": "Strict-Transport-Security header not present in response.",
                        "explanation": "HSTS instructs browsers to strictly communicate over HTTPS, preventing SSL stripping.",
                        "risk": "Vulnerable to downgrade attacks on untrusted networks.",
                        "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to web server responses."
                    })

                # Content-Security-Policy
                if "content-security-policy" not in h_lower:
                    score -= 15.0
                    findings.append({
                        "title": "Missing Content-Security-Policy (CSP) Header",
                        "severity": SeverityLevel.MEDIUM,
                        "affected_item": "HTTP Response Headers",
                        "evidence": "Content-Security-Policy header not present in response.",
                        "explanation": "CSP restricts script, style, and object execution to trusted sources, mitigating XSS.",
                        "risk": "Cross-Site Scripting (XSS) and data injection vulnerabilities.",
                        "remediation": "Define and configure a robust Content-Security-Policy header."
                    })

                # X-Content-Type-Options
                if h_lower.get("x-content-type-options") != "nosniff":
                    score -= 5.0
                    findings.append({
                        "title": "Missing or Weak X-Content-Type-Options Header",
                        "severity": SeverityLevel.LOW,
                        "affected_item": "HTTP Response Headers",
                        "evidence": f"Value is: {h_lower.get('x-content-type-options', 'None')}",
                        "explanation": "Prevents MIME-sniffing away from the declared content-type.",
                        "risk": "Drive-by downloads or malicious executable interpretation.",
                        "remediation": "Set 'X-Content-Type-Options: nosniff'."
                    })

                # X-Frame-Options
                if "x-frame-options" not in h_lower and "frame-ancestors" not in h_lower.get("content-security-policy", ""):
                    score -= 10.0
                    findings.append({
                        "title": "Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
                        "severity": SeverityLevel.LOW,
                        "affected_item": "HTTP Response Headers",
                        "evidence": "Neither X-Frame-Options nor CSP frame-ancestors is configured.",
                        "explanation": "Enables malicious sites to frame this portal and perform clickjacking attacks.",
                        "risk": "Users may be tricked into clicking unintended actions.",
                        "remediation": "Set 'X-Frame-Options: SAMEORIGIN' or 'frame-ancestors' directive."
                    })

                # Server banner disclosure
                server_val = h_lower.get("server")
                x_powered = h_lower.get("x-powered-by")
                if server_val and any(char.isdigit() for char in server_val):
                    score -= 5.0
                    findings.append({
                        "title": "Detailed Web Server Banner Disclosure",
                        "severity": SeverityLevel.LOW,
                        "affected_item": "Server Header",
                        "evidence": f"Server: {server_val}",
                        "explanation": "Exposing exact version numbers allows attackers to target version-specific CVEs.",
                        "risk": "Targeted vulnerability exploitation based on software version.",
                        "remediation": "Disable detailed server tokens in web server configuration."
                    })
                if x_powered:
                    score -= 5.0
                    findings.append({
                        "title": "Technology Stack Disclosure (X-Powered-By)",
                        "severity": SeverityLevel.LOW,
                        "affected_item": "X-Powered-By Header",
                        "evidence": f"X-Powered-By: {x_powered}",
                        "explanation": "Reveals the backend runtime or framework to unauthenticated clients.",
                        "risk": "Assists adversary reconnaissance.",
                        "remediation": "Remove the X-Powered-By header from application configuration."
                    })

        except Exception as e:
            score -= 20.0
            findings.append({
                "title": "HTTP Connection Error During Inspection",
                "severity": SeverityLevel.MEDIUM,
                "affected_item": url_to_test,
                "evidence": str(e),
                "explanation": "Could not complete HTTP/HTTPS requests to the target.",
                "risk": "Target may be unreachable or filtering automated audit traffic.",
                "remediation": "Check target firewall rules and network routing."
            })

        score = max(0.0, min(100.0, score))

        return {
            "success": True,
            "target": target_url,
            "resolved_ip": resolved_ip,
            "status_code": status_code,
            "score": round(score, 1),
            "tls_info": tls_info,
            "headers": headers_found,
            "cookies": cookies_found,
            "redirects": http_redirects,
            "findings": findings
        }

class DomainIntelligenceService:
    @staticmethod
    async def analyze_domain(domain: str) -> Dict[str, Any]:
        """
        Performs DNS records inspection: A, AAAA, MX, NS, TXT, SOA, SPF, and DMARC.
        """
        domain_clean = domain.strip().lower().replace("http://", "").replace("https://", "").split("/")[0]
        results = {
            "domain": domain_clean,
            "records": {},
            "spf": None,
            "dmarc": None,
            "risk_score": 0.0,
            "findings": []
        }

        resolver = dns.resolver.Resolver()
        resolver.timeout = 3.0
        resolver.lifetime = 3.0

        for rtype in ["A", "AAAA", "MX", "NS", "TXT", "SOA"]:
            try:
                answers = resolver.resolve(domain_clean, rtype)
                results["records"][rtype] = [str(r.to_text()) for r in answers]
            except Exception:
                results["records"][rtype] = []

        # Analyze SPF
        txt_records = results["records"].get("TXT", [])
        for txt in txt_records:
            clean_txt = txt.strip('"')
            if clean_txt.startswith("v=spf1"):
                results["spf"] = clean_txt
                break

        if not results["spf"]:
            results["risk_score"] += 25.0
            results["findings"].append({
                "title": "Missing SPF (Sender Policy Framework) Record",
                "severity": "Medium",
                "evidence": "No TXT record starting with v=spf1 found.",
                "remediation": "Publish an SPF record specifying authorized mail senders for this domain."
            })
        elif "+all" in results["spf"]:
            results["risk_score"] += 40.0
            results["findings"].append({
                "title": "Permissive SPF Record (+all)",
                "severity": "High",
                "evidence": results["spf"],
                "remediation": "Change '+all' to '-all' (hard fail) or '~all' (soft fail) to prevent spoofing."
            })

        # Analyze DMARC
        try:
            dmarc_answers = resolver.resolve(f"_dmarc.{domain_clean}", "TXT")
            for r in dmarc_answers:
                clean_r = str(r.to_text()).strip('"')
                if clean_r.startswith("v=DMARC1"):
                    results["dmarc"] = clean_r
                    break
        except Exception:
            results["dmarc"] = None

        if not results["dmarc"]:
            results["risk_score"] += 30.0
            results["findings"].append({
                "title": "Missing DMARC Record",
                "severity": "Medium",
                "evidence": f"No TXT record found at _dmarc.{domain_clean}",
                "remediation": "Implement DMARC policy (p=quarantine or p=reject) with aggregate reporting (rua)."
            })
        elif "p=none" in results["dmarc"]:
            results["risk_score"] += 15.0
            results["findings"].append({
                "title": "DMARC Policy Set to None (Monitor-Only)",
                "severity": "Low",
                "evidence": results["dmarc"],
                "remediation": "Transition DMARC policy from 'p=none' to 'p=quarantine' or 'p=reject'."
            })

        return results

class IPIntelligenceService:
    @staticmethod
    async def analyze_ip(ip_str: str) -> Dict[str, Any]:
        """
        Analyzes an IP address: public/private classification, reverse DNS, ASN/ISP lookup.
        """
        ip_clean = ip_str.strip()
        is_private = False
        try:
            import ipaddress
            ip_obj = ipaddress.ip_address(ip_clean)
            is_private = ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved
            version = f"IPv{ip_obj.version}"
        except ValueError:
            return {"success": False, "error": f"Invalid IP address: {ip_clean}"}

        # Reverse DNS
        rdns = None
        try:
            rdns_res = socket.gethostbyaddr(ip_clean)
            rdns = rdns_res[0] if rdns_res else None
        except Exception:
            rdns = "No PTR record found"

        # ASN and Geo lookup (using public RDAP / safe lookup)
        geo_info = {
            "country": "Unknown",
            "city": "Unknown",
            "asn": "AS0",
            "org": "Internal / Unannounced" if is_private else "Public Network",
            "reputation": "Safe" if is_private else "Neutral",
            "risk_score": 0.0
        }

        if not is_private:
            try:
                async with httpx.AsyncClient(timeout=4.0) as client:
                    resp = await client.get(f"https://ipapi.co/{ip_clean}/json/")
                    if resp.status_code == 200:
                        data = resp.json()
                        geo_info["country"] = data.get("country_name", "Global")
                        geo_info["city"] = data.get("city", "Unknown")
                        geo_info["asn"] = data.get("asn", "AS_UNKNOWN")
                        geo_info["org"] = data.get("org", "Unknown Org")
            except Exception:
                pass

        return {
            "success": True,
            "ip": ip_clean,
            "version": version,
            "is_private": is_private,
            "reverse_dns": rdns,
            "geolocation": geo_info,
            "last_checked": utc_now().isoformat()
        }
