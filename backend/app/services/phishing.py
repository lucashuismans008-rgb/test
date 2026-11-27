import re
from urllib.parse import urlparse
from typing import Dict, Any, List
from app.models.entities import SeverityLevel

SUSPICIOUS_KEYWORDS = [
    "verify", "account-update", "secure-login", "banking", "paypal-service",
    "wallet", "password-reset", "suspicious-activity", "immediate-action",
    "urgent", "action-required", "suspended", "confirm-identity", "sso-auth"
]

SUSPICIOUS_TLDS = [
    ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz", ".buzz", ".work", ".click"
]

class PhishingDetectorService:
    @staticmethod
    def analyze_url(url: str) -> Dict[str, Any]:
        """
        Analyzes a URL for phishing characteristics safely without executing active browser render.
        """
        url_clean = url.strip()
        parsed = urlparse(url_clean)
        hostname = parsed.hostname or url_clean.split("/")[0]
        path = parsed.path

        indicators: List[Dict[str, Any]] = []
        risk_score = 0.0

        # Check for IP address used as hostname
        if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", hostname):
            risk_score += 35.0
            indicators.append({
                "type": "IP_HOSTNAME",
                "severity": "High",
                "detail": f"Raw IP address used as host ({hostname}) instead of a verified domain name."
            })

        # Check for suspicious keywords in domain or path
        keyword_hits = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_clean.lower()]
        if keyword_hits:
            score_addition = min(40.0, len(keyword_hits) * 15.0)
            risk_score += score_addition
            indicators.append({
                "type": "SUSPICIOUS_KEYWORDS",
                "severity": "Medium",
                "detail": f"URL contains phishing lure terms: {', '.join(keyword_hits)}"
            })

        # Check for multiple subdomains (typosquatting / subdomain trickery)
        subdomains = hostname.split(".")
        if len(subdomains) > 4:
            risk_score += 25.0
            indicators.append({
                "type": "EXCESSIVE_SUBDOMAINS",
                "severity": "Medium",
                "detail": f"Excessive subdomain depth ({len(subdomains)} segments) often used in proxy lures."
            })

        # Check for suspicious TLD
        if any(hostname.lower().endswith(tld) for tld in SUSPICIOUS_TLDS):
            risk_score += 20.0
            indicators.append({
                "type": "HIGH_RISK_TLD",
                "severity": "Medium",
                "detail": f"Domain utilizes a high-abuse top-level domain."
            })

        # Check for user info in URL (e.g., http://admin:pass@domain.com or brand@evil.com)
        if parsed.username or "@" in url_clean:
            risk_score += 35.0
            indicators.append({
                "type": "CREDENTIAL_OR_AT_SIGN_IN_URL",
                "severity": "High",
                "detail": "Contains '@' character in URL string, used to mask the actual destination server."
            })

        # Determine level
        risk_score = min(100.0, risk_score)
        if risk_score >= 70.0:
            level = SeverityLevel.CRITICAL
        elif risk_score >= 45.0:
            level = SeverityLevel.HIGH
        elif risk_score >= 20.0:
            level = SeverityLevel.MEDIUM
        else:
            level = SeverityLevel.LOW

        return {
            "target": url,
            "risk_score": round(risk_score, 1),
            "risk_level": level,
            "indicators": indicators,
            "summary": f"Evaluated URL with {len(indicators)} suspicious phishing characteristics identified."
        }

    @staticmethod
    def analyze_email(email_text: str, headers: str = "") -> Dict[str, Any]:
        """
        Analyzes email body text and headers for social engineering, urgency cues, and authentication.
        """
        indicators: List[Dict[str, Any]] = []
        risk_score = 0.0

        urgency_terms = [
            "immediate action", "account locked", "wire transfer", "unauthorized login",
            "verify your identity", "gift card", "payroll", "invoice attached", "final warning"
        ]
        found_urgency = [term for term in urgency_terms if term in email_text.lower()]
        if found_urgency:
            risk_score += min(45.0, len(found_urgency) * 15.0)
            indicators.append({
                "type": "URGENCY_SOCIAL_ENGINEERING",
                "severity": "Medium",
                "detail": f"Urgency / coercive language detected: {', '.join(found_urgency)}"
            })

        # Extract links in email
        urls_found = re.findall(r"https?://[^\s<>\"']+", email_text)
        if urls_found:
            for u in urls_found[:3]:
                url_eval = PhishingDetectorService.analyze_url(u)
                if url_eval["risk_score"] > 30:
                    risk_score += 25.0
                    indicators.append({
                        "type": "SUSPICIOUS_BODY_LINK",
                        "severity": "High",
                        "detail": f"Embedded URL {u} flagged with risk score {url_eval['risk_score']}"
                    })

        # Header checks if provided
        if headers:
            h_lower = headers.lower()
            if "dkim=fail" in h_lower or "spf=fail" in h_lower:
                risk_score += 40.0
                indicators.append({
                    "type": "AUTH_FAILURE",
                    "severity": "Critical",
                    "detail": "Email authentication header indicates SPF or DKIM validation failure."
                })
            elif "dkim=pass" in h_lower and "spf=pass" in h_lower:
                risk_score = max(0.0, risk_score - 20.0)

        risk_score = min(100.0, risk_score)
        if risk_score >= 65.0:
            level = SeverityLevel.CRITICAL
        elif risk_score >= 40.0:
            level = SeverityLevel.HIGH
        elif risk_score >= 20.0:
            level = SeverityLevel.MEDIUM
        else:
            level = SeverityLevel.LOW

        return {
            "risk_score": round(risk_score, 1),
            "risk_level": level,
            "urls_detected": urls_found,
            "indicators": indicators,
            "summary": f"Email text and headers analyzed with {len(indicators)} threat indicators identified."
        }
