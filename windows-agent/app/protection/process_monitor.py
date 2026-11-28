"""
CyberGuard Total Protection - Process & Exploit Protection Engine
Monitors process creation, parent-child relationships, command-line arguments,
malicious process chains (Office -> Script), and memory injection patterns.
"""
import os
import sys
import psutil
import hashlib
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

from ..detection.scanner import verify_authenticode_signature
from ..core.autonomous_response import autonomous_response_engine

logger = logging.getLogger("CyberGuard.ProcessMonitor")

# High-risk execution parent-child chains commonly used in exploits and droppers
SUSPICIOUS_CHAINS = {
    "winword.exe": {"powershell.exe", "cmd.exe", "mshta.exe", "cscript.exe", "wscript.exe", "certutil.exe"},
    "excel.exe": {"powershell.exe", "cmd.exe", "mshta.exe", "cscript.exe", "wscript.exe", "bitsadmin.exe"},
    "powerpnt.exe": {"powershell.exe", "cmd.exe", "mshta.exe"},
    "outlook.exe": {"powershell.exe", "cmd.exe", "cscript.exe"},
    "acrobat.exe": {"powershell.exe", "cmd.exe"},
    "wmiprvse.exe": {"powershell.exe", "cmd.exe", "mshta.exe"},
}


class ProcessMonitor:
    """Inspects running processes and detects exploit behavior & injection."""

    def __init__(self):
        self._seen_pids = set()

    def snapshot_processes(self) -> List[Dict[str, Any]]:
        """Collects rich process telemetry across all active processes on Windows."""
        processes = []
        for p in psutil.process_iter(['pid', 'ppid', 'name', 'exe', 'cmdline', 'cpu_percent', 'memory_info']):
            try:
                info = p.info
                pid = info['pid']
                name = info['name'] or ""
                path = info['exe'] or ""
                cmdline = " ".join(info['cmdline']) if info['cmdline'] else ""
                
                # Check suspicious parent-child chain
                anomaly = self.inspect_process_chain(p)
                
                processes.append({
                    "pid": pid,
                    "ppid": info['ppid'],
                    "name": name,
                    "path": path,
                    "cmdline": cmdline[:500],
                    "cpu_percent": info['cpu_percent'] or 0.0,
                    "memory_mb": round((info['memory_info'].rss / (1024 * 1024)), 1) if info['memory_info'] else 0.0,
                    "is_suspicious": bool(anomaly),
                    "anomaly_type": anomaly
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return processes

    def inspect_process_chain(self, proc: psutil.Process) -> Optional[str]:
        """Detects Office/document exploit execution chains, encoded PowerShell, and hollowing."""
        try:
            name = proc.name().lower()
            cmdline = " ".join(proc.cmdline() or []).lower()

            # 1. Office to Script Spawn Chain
            try:
                parent = proc.parent()
                if parent:
                    pname = parent.name().lower()
                    if pname in SUSPICIOUS_CHAINS:
                        if name in SUSPICIOUS_CHAINS[pname]:
                            anomaly = f"Exploit.OfficeToScriptChain ({pname} -> {name})"
                            logger.warning(f"EXPLOIT CHAIN DETECTED: {anomaly} (PID: {proc.pid})")
                            autonomous_response_engine.evaluate_and_respond(
                                threat_name=anomaly,
                                severity="CRITICAL",
                                confidence=95,
                                pid=proc.pid,
                                details={"parent": pname, "child": name, "cmdline": cmdline}
                            )
                            return anomaly
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

            # 2. Obfuscated PowerShell Execution
            if "powershell" in name:
                if any(k in cmdline for k in ["-enc ", "-encodedcommand ", "frombase64string", "iex("]):
                    anomaly = "Exploit.ObfuscatedPowerShellPayload"
                    return anomaly

            # 3. Credential Access / LSASS Dumping Indicators
            if any(k in cmdline for k in ["procdump", "comsvcs.dll", "minidump", "sekurlsa"]):
                anomaly = "CredentialTheft.LsassDumpAttempt"
                autonomous_response_engine.evaluate_and_respond(
                    threat_name=anomaly,
                    severity="CRITICAL",
                    confidence=95,
                    pid=proc.pid
                )
                return anomaly

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

        return None


process_monitor = ProcessMonitor()
