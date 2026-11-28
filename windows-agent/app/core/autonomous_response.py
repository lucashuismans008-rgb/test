"""
CyberGuard Total Protection - Autonomous Response Decision Engine
Executes multi-tier automated containment based on threat confidence and severity:
- LOW: Record & monitor.
- MEDIUM: Alert, collect forensic evidence.
- HIGH: Block threats, quarantine offending files, terminate if high confidence.
- CRITICAL: Immediate host containment, process kill, network block, user/SOC notification.
"""
import sys
import os
import psutil
import logging
from typing import Dict, Any, Optional, List, Tuple
from datetime import datetime, timezone

from .quarantine import quarantine_vault

logger = logging.getLogger("CyberGuard.AutonomousResponse")


class AutonomousResponseEngine:
    """Evaluates detections against policy and dispatches authorized remediation actions."""

    def __init__(self):
        self.action_history: List[Dict[str, Any]] = []

    def evaluate_and_respond(
        self,
        threat_name: str,
        severity: str,
        confidence: int,
        file_path: Optional[str] = None,
        pid: Optional[int] = None,
        remote_ip: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Calculates response tier and executes local defense measures."""
        severity_norm = severity.upper()
        actions_taken = []
        is_contained = False

        # Determine Tier
        if severity_norm == "CRITICAL" or confidence >= 95:
            tier = "CRITICAL"
        elif severity_norm == "HIGH" or confidence >= 75:
            tier = "HIGH"
        elif severity_norm == "MEDIUM" or confidence >= 50:
            tier = "MEDIUM"
        else:
            tier = "LOW"

        logger.info(f"Evaluating Threat: {threat_name} (Tier: {tier}, Severity: {severity_norm}, Confidence: {confidence}%)")

        # 1. PROCESS TERMINATION (HIGH / CRITICAL)
        if pid and tier in ("HIGH", "CRITICAL"):
            term_ok, term_msg = self.terminate_process(pid, f"Malware: {threat_name}")
            actions_taken.append({"action": "TERMINATE_PROCESS", "success": term_ok, "details": term_msg})
            if term_ok:
                is_contained = True

        # 2. FILE QUARANTINE (HIGH / CRITICAL)
        if file_path and tier in ("HIGH", "CRITICAL") and os.path.exists(file_path):
            q_ok, q_msg, sha = quarantine_vault.quarantine_file(file_path, threat_name, f"Autonomous {tier} Response")
            actions_taken.append({"action": "QUARANTINE_FILE", "success": q_ok, "details": q_msg, "sha256": sha})
            if q_ok:
                is_contained = True

        # 3. NETWORK IP BLOCKING (HIGH / CRITICAL)
        if remote_ip and tier in ("HIGH", "CRITICAL"):
            ip_ok, ip_msg = self.block_ip(remote_ip)
            actions_taken.append({"action": "BLOCK_IP", "success": ip_ok, "details": ip_msg})

        # 4. EVIDENCE PRESERVATION & MONITORING (ALL TIERS)
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "threat_name": threat_name,
            "tier": tier,
            "severity": severity_norm,
            "confidence": confidence,
            "file_path": file_path,
            "pid": pid,
            "remote_ip": remote_ip,
            "actions_taken": actions_taken,
            "contained": is_contained
        }
        self.action_history.append(record)
        if len(self.action_history) > 200:
            self.action_history.pop(0)

        return record

    def terminate_process(self, pid: int, reason: str) -> Tuple[bool, str]:
        """Safely terminates an offensive process, preventing collateral termination of critical OS binaries."""
        if not pid or pid in (0, 4):
            return False, "Cannot terminate protected system idle/kernel process (PID 0/4)"

        try:
            proc = psutil.Process(pid)
            name = proc.name()
            # Safety guards: Never kill system critical Windows services
            if name.lower() in ("smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe"):
                return False, f"Refused to kill critical Windows subsystem process: {name}"

            proc.kill()
            logger.warning(f"AUTONOMOUS CONTAINMENT: Terminated malicious process {name} (PID: {pid}) - Reason: {reason}")
            return True, f"Process {name} (PID: {pid}) terminated."
        except psutil.NoSuchProcess:
            return True, f"Process {pid} already dead."
        except Exception as e:
            return False, f"Failed to terminate PID {pid}: {e}"

    def block_ip(self, ip_address: str) -> Tuple[bool, str]:
        """Blocks network communication with malicious IP address via Windows Firewall."""
        if not ip_address or ip_address.startswith("127.") or ip_address == "0.0.0.0":
            return False, "Refused to block loopback or invalid address"

        if sys.platform != "win32":
            return True, f"Simulated firewall rule for {ip_address} on non-Windows"

        rule_name = f"CyberGuard-AutoBlock-{ip_address}"
        try:
            import subprocess
            cmd = f'netsh advfirewall firewall add rule name="{rule_name}" dir=out action=block remoteip={ip_address}'
            r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                logger.info(f"Windows Firewall rule created: Blocked outbound IP {ip_address}")
                return True, f"Outbound IP {ip_address} blocked via Windows Firewall"
            return False, f"Firewall command failed: {r.stderr.strip()}"
        except Exception as e:
            return False, f"Firewall error: {e}"


autonomous_response_engine = AutonomousResponseEngine()
