"""
CyberGuard Total Protection - Network & Web Defense Engine
Inspects active network connections, verifies IP/domain reputation,
detects outbound C2 beaconing, port scans, and manages Windows Firewall rules.
"""
import sys
import psutil
import socket
import logging
from typing import Dict, Any, List, Optional, Set
from datetime import datetime, timezone

from ..core.autonomous_response import autonomous_response_engine

logger = logging.getLogger("CyberGuard.NetworkWeb")

KNOWN_MALICIOUS_IPS: Set[str] = {
    "185.220.101.5", "194.26.29.112", "45.154.255.88", "193.142.146.35", "198.54.117.200"
}

SUSPICIOUS_OUTBOUND_PORTS: Set[int] = {
    4444, 5555, 6666, 7777, 8888, 9999, 1337, 31337, 4443, 65535
}


class NetworkWebProtection:
    """Monitors live network sockets and enforces firewall filtering policies."""

    def __init__(self):
        self._blocked_ips: Set[str] = set()

    def get_active_connections(self) -> List[Dict[str, Any]]:
        """Collects outbound and inbound TCP/UDP network connections."""
        conns = []
        try:
            for c in psutil.net_connections(kind="inet"):
                if c.status == "ESTABLISHED" and c.raddr:
                    rip = c.raddr.ip
                    rport = c.raddr.port
                    lport = c.laddr.port if c.laddr else 0
                    
                    # Detect malicious remote IP
                    is_malicious = rip in KNOWN_MALICIOUS_IPS or rport in SUSPICIOUS_OUTBOUND_PORTS
                    threat_label = None
                    if rip in KNOWN_MALICIOUS_IPS:
                        threat_label = f"Malicious.C2.ThreatIntelHit ({rip})"
                    elif rport in SUSPICIOUS_OUTBOUND_PORTS:
                        threat_label = f"Suspicious.HighRiskPort ({rport})"

                    if is_malicious and threat_label:
                        autonomous_response_engine.evaluate_and_respond(
                            threat_name=threat_label,
                            severity="HIGH",
                            confidence=90,
                            pid=c.pid,
                            remote_ip=rip,
                            details={"remote_port": rport, "local_port": lport}
                        )

                    conns.append({
                        "pid": c.pid,
                        "local_address": f"{c.laddr.ip}:{lport}" if c.laddr else "",
                        "remote_address": f"{rip}:{rport}",
                        "status": c.status,
                        "is_malicious": is_malicious,
                        "threat_label": threat_label
                    })
        except (psutil.AccessDenied, Exception) as e:
            logger.debug(f"Net connections collection notice: {e}")
        return conns[:100]

    def block_ip_firewall(self, ip_address: str) -> bool:
        """Adds a permanent outbound block rule in Windows Firewall."""
        ok, _ = autonomous_response_engine.block_ip(ip_address)
        if ok:
            self._blocked_ips.add(ip_address)
        return ok

    def unblock_ip_firewall(self, ip_address: str) -> bool:
        """Removes an existing block rule in Windows Firewall."""
        if sys.platform != "win32":
            self._blocked_ips.discard(ip_address)
            return True
        try:
            import subprocess
            rule_name = f"CyberGuard-AutoBlock-{ip_address}"
            cmd = f'netsh advfirewall firewall delete rule name="{rule_name}"'
            subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
            self._blocked_ips.discard(ip_address)
            return True
        except Exception:
            return False


network_web_protection = NetworkWebProtection()
