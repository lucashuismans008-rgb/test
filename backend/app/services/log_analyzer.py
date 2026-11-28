import re
import json
import csv
import io
from typing import Dict, Any, List
from datetime import datetime, timezone
from app.models.entities import SeverityLevel

def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)

class LogAnalyzerService:
    @staticmethod
    def parse_logs(log_content: str, log_format: str = "auto") -> List[Dict[str, Any]]:
        """
        Parses multi-format logs: Windows Event Logs, Syslog, Web Server (Common/Combined), JSON, CSV.
        Correlates security indicators: brute force, privilege escalation, suspicious process commands.
        """
        lines = [line.strip() for line in log_content.strip().splitlines() if line.strip()]
        parsed_events = []

        for line in lines:
            event = {
                "timestamp": utc_now().isoformat(),
                "source": "Generic",
                "severity": SeverityLevel.INFO,
                "raw_message": line,
                "parsed_fields": {},
                "suspicious_indicators": []
            }

            # 1. JSON Log
            if line.startswith("{") and line.endswith("}"):
                try:
                    data = json.loads(line)
                    event["source"] = data.get("source", "JSON Log")
                    event["parsed_fields"] = data
                    event["timestamp"] = data.get("timestamp", event["timestamp"])
                except Exception:
                    pass

            # 2. Windows Event Log Indicators
            if "EventID" in line or "4625" in line or "4624" in line or "4672" in line or "7045" in line:
                event["source"] = "Windows Event Log"
                if "4625" in line:
                    event["severity"] = SeverityLevel.HIGH
                    event["suspicious_indicators"].append("EventID 4625: An account failed to log on (Potential Brute Force).")
                elif "4672" in line:
                    event["severity"] = SeverityLevel.MEDIUM
                    event["suspicious_indicators"].append("EventID 4672: Special privileges assigned to new logon.")
                elif "7045" in line:
                    event["severity"] = SeverityLevel.HIGH
                    event["suspicious_indicators"].append("EventID 7045: A new service was installed on the system (Potential Persistence).")
                elif "4720" in line:
                    event["severity"] = SeverityLevel.HIGH
                    event["suspicious_indicators"].append("EventID 4720: A user account was created.")

            # 3. Web Server Access Log (Nginx/Apache)
            web_match = re.search(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) \S+" (\d{3}) (\d+|-)', line)
            if web_match:
                event["source"] = "Web Server"
                ip, dt_str, method, path, status, size = web_match.groups()
                event["parsed_fields"] = {
                    "client_ip": ip,
                    "date": dt_str,
                    "method": method,
                    "path": path,
                    "status_code": int(status),
                    "size": size
                }
                if int(status) in [401, 403]:
                    event["severity"] = SeverityLevel.MEDIUM
                if re.search(r"(\.\./|union\s+select|<script|eval\(|etc/passwd)", path, re.IGNORECASE):
                    event["severity"] = SeverityLevel.CRITICAL
                    event["suspicious_indicators"].append(f"Web Injection / Traversal pattern in URI: {path}")

            # 4. Syslog (RFC 3164 / 5424)
            syslog_match = re.search(r'^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:]+):\s+(.*)$', line)
            if syslog_match:
                ts, host, daemon, msg = syslog_match.groups()
                event["source"] = f"Syslog ({daemon})"
                event["parsed_fields"] = {"host": host, "daemon": daemon, "message": msg}
                if "Failed password" in msg or "authentication failure" in msg:
                    event["severity"] = SeverityLevel.HIGH
                    event["suspicious_indicators"].append("Syslog Authentication Failure")
                elif "sudo:" in daemon and "COMMAND=" in msg:
                    event["severity"] = SeverityLevel.MEDIUM
                    event["suspicious_indicators"].append(f"Sudo Command Execution: {msg}")

            # Check general attack signatures
            if any(term in line.lower() for term in ["mimikatz", "c2", "cobalt strike", "meterpreter", "reverse shell", "nc -e"]):
                event["severity"] = SeverityLevel.CRITICAL
                event["suspicious_indicators"].append("Known Adversary Tooling signature matched in log text")

            parsed_events.append(event)

        return parsed_events
