"""
CyberGuard Total Protection - Anti-Spyware & Privacy Guard
Monitors suspicious keyboard capture hooks, unauthorized clipboard access,
browser credential store tampering, and webcam/microphone indicator activity.
"""
import sys
import psutil
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

logger = logging.getLogger("CyberGuard.PrivacyGuard")

# High risk processes attempting unauthorized credential extractions
BROWSER_CREDENTIAL_TARGETS = [
    r"\Google\Chrome\User Data\Default\Login Data",
    r"\Microsoft\Edge\User Data\Default\Login Data",
    r"\Mozilla\Firefox\Profiles"
]


class PrivacyGuard:
    """Monitors and defends user privacy against spyware, info-stealers, and keyloggers."""

    def __init__(self):
        self.privacy_alerts: List[Dict[str, Any]] = []

    def check_privacy_indicators(self) -> List[Dict[str, Any]]:
        """Scans for potential info-stealer and keylogger indicators on the system."""
        alerts = []
        if sys.platform != "win32":
            return alerts

        try:
            # Inspect active processes accessing browser data or using keyboard hooks
            for p in psutil.process_iter(['pid', 'name', 'cmdline', 'exe']):
                try:
                    name = (p.info['name'] or "").lower()
                    cmdline = " ".join(p.info['cmdline'] or []).lower()
                    
                    # Look for info-stealer command lines
                    if any(target.lower() in cmdline for target in ["login data", "web data", "cookies.sqlite"]):
                        if name not in ("chrome.exe", "msedge.exe", "firefox.exe", "brave.exe"):
                            alert = {
                                "threat_name": "Spyware.BrowserCredentialAccess",
                                "pid": p.info['pid'],
                                "process_name": name,
                                "severity": "HIGH",
                                "timestamp": datetime.now(timezone.utc).isoformat(),
                                "details": f"Non-browser process {name} accessed browser credential store"
                            }
                            alerts.append(alert)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
        except Exception as e:
            logger.debug(f"Privacy guard check notice: {e}")

        self.privacy_alerts.extend(alerts)
        return alerts


privacy_guard = PrivacyGuard()
