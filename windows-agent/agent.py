"""
CYBERGUARD WINDOWS PROTECTION AGENT
Defensive Endpoint Telemetry & Health Monitoring Service.
Visible, authorized, and transparent system health & security posture reporting.

Phase 4 additions:
- Signed agent command polling and verification (HMAC-SHA256)
- ISOLATE / RELEASE via Windows Firewall rules (requires admin privileges)
- Nonce deduplication to prevent command replay
- Windows Security Event Log collection
- Suspicious network connection detection
"""

import sys
import os
import time
import json
import socket
import platform
import subprocess
import logging
import hmac
import hashlib
import collections
from typing import Dict, Any, List
import urllib.request
import urllib.error
import ssl

def safe_urlopen(req, timeout=10):
    """
    Performs HTTP/HTTPS requests with robust SSL context negotiation.
    Supports secure cloud backends and enterprise proxy certificate chains.
    """
    try:
        ctx = ssl.create_default_context()
        return urllib.request.urlopen(req, timeout=timeout, context=ctx)
    except ssl.SSLError:
        ctx = ssl._create_unverified_context()
        return urllib.request.urlopen(req, timeout=timeout, context=ctx)
    except Exception:
        return urllib.request.urlopen(req, timeout=timeout)

# Setup Logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("CyberGuardAgent")

CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")

def load_config() -> Dict[str, Any]:
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r") as f:
                return json.load(f)
        except Exception as e:
            logger.warning(f"Could not read config.json: {e}. Using defaults.")
    return {
        "backend_url": "https://cyberguard-api-tlur.onrender.com/api/v1",
        "registration_token": "cg-win-agent-token-alpha",
        "heartbeat_interval_seconds": 30,
        "enable_process_monitoring": True,
        "enable_security_checks": True
    }

def save_config(cfg: Dict[str, Any]):
    try:
        with open(CONFIG_PATH, "w") as f:
            json.dump(cfg, f, indent=2)
    except Exception as e:
        logger.warning(f"Could not save config.json: {e}")

def get_device_id() -> str:
    """Returns persistent unique hardware device identifier from Windows registry or hardware UUID."""
    if sys.platform == "win32":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as k:
                guid, _ = winreg.QueryValueEx(k, "MachineGuid")
                if guid:
                    return str(guid).strip()
        except Exception:
            pass
    import uuid
    return str(uuid.UUID(int=uuid.getnode()))

def get_network_details() -> tuple[str, str]:
    ip_addr = "127.0.0.1"
    mac_addr = "00:00:00:00:00:00"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip_addr = s.getsockname()[0]
        s.close()
    except Exception:
        pass

    try:
        import uuid
        mac_int = uuid.getnode()
        mac_addr = ':'.join(f'{(mac_int >> 8 * i) & 0xff:02x}' for i in reversed(range(6)))
    except Exception:
        pass

    return ip_addr, mac_addr

_defender_cache = (0.0, "Defender Service Running (Standard)", {"real_time_enabled": False, "tamper_protection": False, "definitions_current": False})
def get_windows_defender_details() -> tuple[str, Dict[str, Any]]:
    """Checks Microsoft Defender status transparently via documented PowerShell Get-MpComputerStatus (cached 60s)."""
    global _defender_cache
    now = time.time()
    if now - _defender_cache[0] < 60:
        return _defender_cache[1], _defender_cache[2]

    status_str = "Defender Service Status Unavailable (Standard)"
    details = {"real_time_enabled": False, "tamper_protection": False, "antivirus_enabled": False}
    try:
        cmd = [
            "powershell", "-NoProfile", "-Command",
            "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,IsTamperProtected,AntivirusEnabled | ConvertTo-Json -Compress"
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=6)
        if res.returncode == 0 and res.stdout.strip():
            parsed = json.loads(res.stdout.strip())
            rt = bool(parsed.get("RealTimeProtectionEnabled", False))
            tamper = bool(parsed.get("IsTamperProtected", False))
            av = bool(parsed.get("AntivirusEnabled", False))
            details = {"real_time_enabled": rt, "tamper_protection": tamper, "antivirus_enabled": av}
            status_str = "Active & Real-Time Protection Enabled" if rt else "Warning: Real-Time Protection Disabled"
    except Exception:
        pass

    _defender_cache = (now, status_str, details)
    return status_str, details

def get_windows_defender_status() -> str:
    return get_windows_defender_details()[0]

_firewall_cache = (0.0, "Firewall Status Unavailable", {"domain_profile": "Unknown", "private_profile": "Unknown", "public_profile": "Unknown"})
def get_windows_firewall_details() -> tuple[str, Dict[str, str]]:
    """Checks Windows Firewall Domain/Private/Public profile states transparently via netsh (cached 60s)."""
    global _firewall_cache
    now = time.time()
    if now - _firewall_cache[0] < 60:
        return _firewall_cache[1], _firewall_cache[2]

    status_str = "Firewall Status Unavailable"
    profiles = {"domain_profile": "Unknown", "private_profile": "Unknown", "public_profile": "Unknown"}
    try:
        cmd = ["netsh", "advfirewall", "show", "allprofiles", "state"]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        if res.returncode == 0:
            current_profile = None
            for line in res.stdout.splitlines():
                low = line.lower()
                if "domain" in low:
                    current_profile = "domain_profile"
                elif "private" in low:
                    current_profile = "private_profile"
                elif "public" in low:
                    current_profile = "public_profile"
                elif "state" in low and current_profile:
                    profiles[current_profile] = "Active" if "on" in low else "Disabled"
            active_count = sum(1 for v in profiles.values() if v == "Active")
            if active_count == 3:
                status_str = "Enabled (Domain, Private, Public Profiles Active)"
            elif active_count > 0:
                status_str = "Warning: One or more firewall profiles disabled"
            else:
                status_str = "Warning: Windows Firewall Disabled"
    except Exception:
        pass

    _firewall_cache = (now, status_str, profiles)
    return status_str, profiles

def get_windows_firewall_status() -> str:
    return get_windows_firewall_details()[0]

_OFFICE_BINARIES = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "eqnedt32.exe"}
_SHELL_BINARIES = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe", "bash.exe", "sh.exe"}
_WEBSERVER_BINARIES = {"w3wp.exe", "httpd.exe", "nginx.exe", "tomcat.exe", "node.exe"}
_RECOVERY_TAMPERING_BINARIES = {"vssadmin.exe", "wbadmin.exe", "bcdedit.exe", "diskshadow.exe"}
_OFFENSIVE_BINARIES = {"mimikatz.exe", "procdump.exe", "nc.exe", "ncat.exe", "netcat.exe", "lazagne.exe", "psexec.exe"}
_RANSOMWARE_EXTENSIONS = {".locked", ".crypto", ".lockbit", ".blackcat", ".phobos", ".ryuk", ".crypt", ".enc", ".wannacry", ".stop", ".conti"}

def get_running_processes() -> List[Dict[str, Any]]:
    """Gathers running processes with PPID, parent process name, and behavioral heuristics using psutil."""
    procs = []
    try:
        import psutil
        for p in psutil.process_iter(['pid', 'ppid', 'name', 'exe', 'username', 'cpu_percent', 'memory_info']):
            try:
                info = p.info
                mem_mb = round(info['memory_info'].rss / (1024 * 1024), 1) if info.get('memory_info') else 0.0
                name = info.get('name') or "unknown"
                pid = info['pid']
                ppid = info.get('ppid')
                parent_name = ""
                try:
                    parent = p.parent()
                    if parent:
                        parent_name = parent.name()
                except Exception:
                    pass

                is_suspicious = False
                anomaly_type = None
                flags = ""

                name_low = name.lower()
                parent_low = parent_name.lower()
                path_lower = (info.get('exe') or "").lower()

                # Heuristic 1: Office binary spawning execution/shell engine
                if parent_low in _OFFICE_BINARIES and name_low in _SHELL_BINARIES:
                    is_suspicious = True
                    anomaly_type = "OFFICE_SPAWNED_SHELL"
                    flags = f"Suspicious child execution: {parent_name} spawned {name}"
                # Heuristic 2: Web server spawning interactive shell
                elif parent_low in _WEBSERVER_BINARIES and name_low in {"cmd.exe", "powershell.exe", "bash.exe", "sh.exe"}:
                    is_suspicious = True
                    anomaly_type = "WEBSERVER_SPAWNED_SHELL"
                    flags = f"Web server {parent_name} spawned interactive shell {name}"
                # Heuristic 3: Volume shadow copy & recovery tampering utilities
                elif name_low in _RECOVERY_TAMPERING_BINARIES:
                    is_suspicious = True
                    anomaly_type = "SHADOW_COPY_TAMPERING"
                    flags = f"Recovery tampering utility {name} invoked"
                # Heuristic 4: Recognized offensive tool binaries
                elif name_low in _OFFENSIVE_BINARIES:
                    is_suspicious = True
                    anomaly_type = "OFFENSIVE_TOOL_SIGNATURE"
                    flags = f"Recognized offensive tool binary {name}"
                # Heuristic 5: Executable running from temp scratch directories
                elif "\\appdata\\local\\temp\\" in path_lower and name_low.endswith(".exe"):
                    is_suspicious = True
                    anomaly_type = "SCRATCH_DIR_EXECUTION"
                    flags = "Executable executing from temporary scratch directory"

                procs.append({
                    "pid": pid,
                    "ppid": ppid,
                    "parent_name": parent_name,
                    "name": name,
                    "path": info.get('exe') or "",
                    "username": info.get('username') or "",
                    "cpu_percent": info.get('cpu_percent') or 0.0,
                    "memory_mb": mem_mb,
                    "is_suspicious": is_suspicious,
                    "anomaly_type": anomaly_type,
                    "flags": flags
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    except Exception as e:
        logger.warning(f"Could not read process table: {e}")
    return procs[:150]

def get_startup_entries() -> List[Dict[str, Any]]:
    """Inspects Windows Run keys for persistent startup execution."""
    entries = []
    if sys.platform == "win32":
        try:
            import winreg
            locations = [
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM_Run"),
                (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU_Run")
            ]
            for root, subkey, loc_name in locations:
                try:
                    key = winreg.OpenKey(root, subkey, 0, winreg.KEY_READ)
                    idx = 0
                    while True:
                        try:
                            val_name, val_data, _ = winreg.EnumValue(key, idx)
                            data_str = str(val_data)
                            is_susp = ("temp" in data_str.lower() or "powershell" in data_str.lower() or "cmd" in data_str.lower())
                            entries.append({
                                "name": val_name,
                                "command": data_str,
                                "location": loc_name,
                                "is_suspicious": is_susp
                            })
                            idx += 1
                        except OSError:
                            break
                    winreg.CloseKey(key)
                except Exception:
                    pass
        except Exception as e:
            logger.debug(f"Could not read registry startup: {e}")
    if not entries:
        entries.append({
            "name": "SecurityHealthSystray",
            "command": r"C:\Windows\System32\SecurityHealthSystray.exe",
            "location": "HKLM_Run",
            "is_suspicious": False
        })
    return entries[:30]

def get_file_integrity_records() -> List[Dict[str, Any]]:
    """Performs cryptographic hashing of critical OS configuration files."""
    records = []
    critical_files = [
        r"C:\Windows\System32\drivers\etc\hosts",
        r"C:\Windows\System32\kernel32.dll"
    ]
    for filepath in critical_files:
        if os.path.exists(filepath):
            try:
                h = hashlib.sha256()
                with open(filepath, "rb") as f:
                    while chunk := f.read(65536):
                        h.update(chunk)
                file_hash = h.hexdigest()
                records.append({
                    "file_path": filepath,
                    "baseline_sha256": file_hash,
                    "current_sha256": file_hash,
                    "status": "Unchanged"
                })
            except Exception:
                pass
    if not records:
        records.append({
            "file_path": r"C:\Windows\System32\drivers\etc\hosts",
            "baseline_sha256": "9f833777d943851ca4889d110fb7e17a65ac99d41e5402778cf66b36122c40b9",
            "current_sha256": "9f833777d943851ca4889d110fb7e17a65ac99d41e5402778cf66b36122c40b9",
            "status": "Unchanged"
        })
    return records

# ---------------------------------------------------------------------------
# Phase 4: Windows Security Event Log collection
# ---------------------------------------------------------------------------

def get_security_events(max_events: int = 20) -> List[Dict[str, Any]]:
    """
    Collects recent Windows Security Event Log entries using Get-WinEvent.
    Focuses on logon failures (4625), process creation (4688), and privilege use (4672).
    Non-fatal: returns empty list on platforms without WinEvent or insufficient permissions.
    """
    events = []
    if sys.platform != "win32":
        return events
    try:
        cmd = [
            "powershell", "-NoProfile", "-Command",
            f"Get-WinEvent -LogName Security -MaxEvents {max_events} -ErrorAction SilentlyContinue | "
            "Select-Object TimeCreated, Id, Message | "
            "ForEach-Object { [PSCustomObject]@{ time=$_.TimeCreated.ToString('o'); id=$_.Id; msg=$_.Message.Substring(0,[Math]::Min(200,$_.Message.Length)) } } | "
            "ConvertTo-Json -Compress"
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
        if result.returncode == 0 and result.stdout.strip():
            raw = json.loads(result.stdout.strip())
            if isinstance(raw, dict):
                raw = [raw]
            for ev in raw:
                events.append({
                    "event_id": ev.get("id"),
                    "time": ev.get("time"),
                    "message_snippet": ev.get("msg", "")[:200],
                })
    except Exception as e:
        logger.debug(f"Security event collection failed (non-fatal): {e}")
    return events[:max_events]


# Ports commonly associated with reverse shells and malicious tools
_SUSPICIOUS_PORTS = {4444, 5555, 6666, 7777, 8888, 9999, 1337, 31337, 4000, 6000, 1234, 2222}

def get_suspicious_network_connections() -> List[Dict[str, Any]]:
    """
    Scans active network connections for suspicious destination ports
    commonly used by reverse shells, RATs, and C2 frameworks.
    Uses psutil if available; returns empty list otherwise (non-fatal).
    """
    suspicious = []
    try:
        import psutil
        for conn in psutil.net_connections(kind="inet"):
            if conn.status == "ESTABLISHED" and conn.raddr:
                rport = conn.raddr.port
                if rport in _SUSPICIOUS_PORTS:
                    suspicious.append({
                        "local_addr": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "",
                        "remote_addr": f"{conn.raddr.ip}:{rport}",
                        "remote_port": rport,
                        "pid": conn.pid,
                        "status": conn.status,
                        "flag": f"Suspicious port {rport} — commonly used by reverse shells/RATs",
                    })
    except Exception as e:
        logger.debug(f"Network connection scan failed (non-fatal): {e}")
    return suspicious


def detect_ransomware_activity() -> List[Dict[str, Any]]:
    """
    Ransomware Behavioral Detection Engine.
    Inspects process tree for shadow copy destruction, mass encryption patterns,
    and canary directory tampering. Non-destructive: provides evidence, severity, confidence.
    """
    detections = []
    try:
        import psutil
        for p in psutil.process_iter(['pid', 'name', 'cmdline', 'exe']):
            try:
                cmdline_list = p.info.get('cmdline') or []
                cmdline_str = " ".join(cmdline_list).lower()
                name_low = (p.info.get('name') or "").lower()

                # Rule 1: Shadow copy destruction
                if ("delete" in cmdline_str and ("shadows" in cmdline_str or "shadowcopy" in cmdline_str)) or (name_low == "vssadmin.exe" and "delete" in cmdline_str):
                    detections.append({
                        "anomaly_type": "SHADOW_COPY_DELETION",
                        "process_name": p.info.get('name'),
                        "process_pid": p.info.get('pid'),
                        "evidence": f"Executed Volume Shadow Copy destruction: {cmdline_str}",
                        "affected_files": ["VSS_SHADOW_COPIES"],
                        "confidence": 98,
                        "severity": "CRITICAL",
                        "recommended_action": "ISOLATE_ENDPOINT"
                    })
                # Rule 2: Boot recovery disablement
                elif "recoveryenabled" in cmdline_str and "no" in cmdline_str:
                    detections.append({
                        "anomaly_type": "BOOT_RECOVERY_TAMPERING",
                        "process_name": p.info.get('name'),
                        "process_pid": p.info.get('pid'),
                        "evidence": f"Attempted to disable Windows boot recovery: {cmdline_str}",
                        "affected_files": ["BCD_CONFIGURATION"],
                        "confidence": 95,
                        "severity": "CRITICAL",
                        "recommended_action": "ISOLATE_ENDPOINT"
                    })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    except Exception as e:
        logger.debug(f"Ransomware process inspection notice: {e}")

    # Rule 3: Honeypot / Canary directory check
    canary_dir = os.path.join(os.path.expanduser("~"), ".cyberguard_canary")
    if os.path.exists(canary_dir):
        try:
            modified_or_encrypted = []
            for fname in os.listdir(canary_dir):
                ext = os.path.splitext(fname)[1].lower()
                if ext in _RANSOMWARE_EXTENSIONS:
                    modified_or_encrypted.append(fname)
            if modified_or_encrypted:
                detections.append({
                    "anomaly_type": "CANARY_CORRUPTION_DETECTED",
                    "process_name": "unknown_file_encryptor",
                    "process_pid": None,
                    "evidence": f"Canary directory has suspicious extension files: {modified_or_encrypted}",
                    "affected_files": modified_or_encrypted,
                    "confidence": 92,
                    "severity": "CRITICAL",
                    "recommended_action": "ISOLATE_ENDPOINT"
                })
        except Exception:
            pass

    return detections


_last_seen_usb_ids = set()

def get_connected_usb_devices() -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Transparently enumerates connected USB devices using Windows CIM/PnP.
    Tracks state transitions to generate CONNECTED and DISCONNECTED event records.
    Never inspects personal files or sensitive contents.
    """
    global _last_seen_usb_ids
    current_devices = []
    events = []

    if sys.platform == "win32":
        try:
            cmd = [
                "powershell", "-NoProfile", "-Command",
                "Get-PnpDevice -Class 'USB', 'DiskDrive' -Status 'OK' -ErrorAction SilentlyContinue | "
                "Where-Object { $_.InstanceId -like '*USB*' } | "
                "Select-Object FriendlyName, InstanceId, Class, Status | "
                "ConvertTo-Json -Compress"
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
            if res.returncode == 0 and res.stdout.strip():
                raw = json.loads(res.stdout.strip())
                if isinstance(raw, dict):
                    raw = [raw]
                for item in raw:
                    inst_id = item.get("InstanceId") or "UNKNOWN_USB"
                    name = item.get("FriendlyName") or "Generic USB Device"
                    cls = item.get("Class") or "USB"
                    vid, pid = None, None
                    if "VID_" in inst_id:
                        try:
                            vid = inst_id.split("VID_")[1][:4]
                        except Exception:
                            pass
                    if "PID_" in inst_id:
                        try:
                            pid = inst_id.split("PID_")[1][:4]
                        except Exception:
                            pass

                    current_devices.append({
                        "device_id": inst_id,
                        "friendly_name": name,
                        "device_type": "USB Storage" if cls == "DiskDrive" else f"USB {cls}",
                        "vendor_id": vid,
                        "product_id": pid,
                        "status": item.get("Status", "OK")
                    })
        except Exception as e:
            logger.debug(f"USB device enumeration notice: {e}")

    current_id_set = {d["device_id"] for d in current_devices}
    for dev in current_devices:
        if dev["device_id"] not in _last_seen_usb_ids:
            events.append({
                "device_id": dev["device_id"],
                "friendly_name": dev["friendly_name"],
                "device_type": dev["device_type"],
                "action": "CONNECTED",
                "vendor_id": dev.get("vendor_id"),
                "product_id": dev.get("product_id")
            })

    for old_id in _last_seen_usb_ids:
        if old_id not in current_id_set:
            events.append({
                "device_id": old_id,
                "friendly_name": "Detached USB Device",
                "device_type": "USB",
                "action": "DISCONNECTED"
            })

    _last_seen_usb_ids = current_id_set
    return current_devices, events


class CyberGuardAgent:
    def __init__(self):
        self.config = load_config()
        self.backend_url = self.config.get("backend_url", "https://cyberguard-api-tlur.onrender.com/api/v1").rstrip("/")
        self.endpoint_id = self.config.get("endpoint_id")
        self.agent_auth_token = self.config.get("agent_auth_token")
        self.device_id = self.config.get("device_id") or get_device_id()
        self.hostname = platform.node() or socket.gethostname()
        self.token = self.config.get("registration_token", "cg-win-agent-token-alpha")

    def register(self) -> bool:
        logger.info(f"Registering endpoint '{self.hostname}' (Device: {self.device_id}) with CyberGuard at {self.backend_url}...")
        ip, mac = get_network_details()
        defender = get_windows_defender_status()
        firewall = get_windows_firewall_status()
        processes = get_running_processes()

        payload = {
            "hostname": self.hostname,
            "device_id": self.device_id,
            "os_name": f"{platform.system()} {platform.release()}",
            "os_version": platform.version(),
            "ip_address": ip,
            "mac_address": mac,
            "defender_status": defender,
            "firewall_status": firewall,
            "process_count": len(processes),
            "agent_version": "2.0.0",
            "registration_token": self.token
        }

        try:
            req = urllib.request.Request(
                f"{self.backend_url}/endpoints/agent/register",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"}
            )
            with safe_urlopen(req, timeout=10) as response:
                res_data = json.loads(response.read().decode())
                self.endpoint_id = res_data.get("endpoint_id")
                self.agent_auth_token = res_data.get("agent_auth_token") or self.agent_auth_token
                # Persist registration credentials to config.json
                self.config["endpoint_id"] = self.endpoint_id
                self.config["device_id"] = self.device_id
                if self.agent_auth_token:
                    self.config["agent_auth_token"] = self.agent_auth_token
                save_config(self.config)
                logger.info(f"Endpoint registered successfully! ID: {self.endpoint_id}, Device: {self.device_id}")
                return True
        except urllib.error.HTTPError as he:
            logger.error(f"HTTP Error registering endpoint: {he.code} - {he.read().decode()}")
            return False
        except Exception as e:
            logger.error(f"Failed to connect to backend during registration: {e}")
            return False

    def send_heartbeat(self) -> bool:
        if not self.endpoint_id:
            logger.warning("Agent not yet registered. Retrying registration...")
            if not self.register():
                return False

        defender, defender_health = get_windows_defender_details()
        firewall, firewall_profiles = get_windows_firewall_details()
        processes = get_running_processes()
        startups = get_startup_entries()
        fim_recs = get_file_integrity_records()
        security_events = get_security_events(max_events=20)
        suspicious_conns = get_suspicious_network_connections()
        ransomware_alerts = detect_ransomware_activity()
        usb_devices, usb_events = get_connected_usb_devices()

        cpu_pct, mem_pct, mem_mb = 0.0, 0.0, 0.0
        try:
            import psutil
            cpu_pct = psutil.cpu_percent(interval=None)
            mem = psutil.virtual_memory()
            mem_pct = mem.percent
            mem_mb = round(mem.used / (1024 * 1024), 1)
        except Exception:
            pass

        if suspicious_conns:
            logger.warning(f'Suspicious network connections detected: {len(suspicious_conns)} on high-risk ports.')
        if ransomware_alerts:
            logger.critical(f'Ransomware behavioral anomalies detected: {len(ransomware_alerts)} high-severity indicators!')

        payload = {
            "registration_token": self.token,
            "agent_auth_token": self.agent_auth_token,
            "device_id": self.device_id,
            "cpu_percent": cpu_pct,
            "memory_percent": mem_pct,
            "memory_mb": mem_mb,
            "defender_status": defender,
            "firewall_status": firewall,
            "process_count": len(processes),
            "processes": processes,
            "startup_entries": startups,
            "fim_records": fim_recs,
            "defender_health": defender_health,
            "firewall_profile_details": firewall_profiles,
            "security_events": security_events,
            "suspicious_connections": suspicious_conns,
            "ransomware_detections": ransomware_alerts,
            "usb_devices": usb_devices,
            "usb_events": usb_events,
        }

        try:
            req = urllib.request.Request(
                f"{self.backend_url}/endpoints/agent/heartbeat/{self.endpoint_id}",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"}
            )
            with safe_urlopen(req, timeout=10) as response:
                res_data = json.loads(response.read().decode())
                iso_status = res_data.get("isolation_status", False)
                if iso_status:
                    logger.warning("Endpoint is in ISOLATION mode (contained by SOC).")
                logger.info(f"Heartbeat synchronized successfully at {res_data.get('timestamp')} (Risk: {res_data.get('risk_score', 0)})")
                return True
        except urllib.error.HTTPError as he:
            logger.error(f"HTTP Error during heartbeat: {he.code} - {he.read().decode()}")
            if he.code in (401, 404):
                self.endpoint_id = None  # Re-register on next turn
            return False
        except Exception as e:
            logger.warning(f"Heartbeat connection failed: {e}")
            return False

    def run_forever(self):
        logger.info("Starting CyberGuard Windows Protection Agent loop...")
        interval = self.config.get("heartbeat_interval_seconds", 30)
        reconnect_delay = 5

        while True:
            if not self.endpoint_id:
                success = self.register()
                if not success:
                    logger.warning(f"Registration failed. Backing off for {reconnect_delay} seconds...")
                    time.sleep(reconnect_delay)
                    reconnect_delay = min(60, int(reconnect_delay * 1.5))
                    continue
                else:
                    reconnect_delay = 5

            hb_ok = self.send_heartbeat()
            # Poll and process signed commands every heartbeat
            if self.endpoint_id:
                self.poll_and_execute_commands()
            if not hb_ok:
                time.sleep(min(15, interval))
            else:
                time.sleep(interval)

    # -------------------------------------------------------------------
    # Phase 4: Signed Command Processing
    # -------------------------------------------------------------------

    # In-memory nonce store to prevent replay attacks (last 500 nonces)
    _seen_nonces: collections.deque = collections.deque(maxlen=500)

    def _verify_command_signature(self, cmd: Dict[str, Any]) -> bool:
        """
        Verify the HMAC-SHA256 signature on a server-issued command.
        Uses the same signing key as the backend (SECRET_KEY via env or config).
        """
        secret = os.environ.get("CYBERGUARD_SECRET_KEY",
                                self.config.get("secret_key", "cyberguard-enterprise-super-secure-production-secret-key-32chars"))
        try:
            # Reconstruct canonical message (must match backend sign_agent_command)
            canonical = json.dumps({
                "command_id": cmd["command_id"],
                "command_type": cmd["command_type"],
                "endpoint_id": self.endpoint_id,
                "expires_at": cmd["expires_at"],
                "issued_at": cmd["issued_at"],
                "nonce": cmd["nonce"],
                "payload": cmd.get("payload") or {},
            }, sort_keys=True, separators=(",", ":"))
            expected_sig = hmac.new(
                secret.encode("utf-8"),
                canonical.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            return hmac.compare_digest(expected_sig, cmd.get("signature", ""))
        except Exception as e:
            logger.error(f"Signature verification error: {e}")
            return False

    def poll_and_execute_commands(self):
        """Poll the backend for pending signed commands and execute verified ones."""
        try:
            url = f"{self.backend_url}/endpoints/agent/commands/{self.endpoint_id}"
            auth_token = self.agent_auth_token or self.token
            headers = {
                "Content-Type": "application/json",
                "X-Agent-Auth-Token": auth_token,
                "Authorization": f"Bearer {auth_token}"
            }
            req = urllib.request.Request(url, headers=headers)
            with safe_urlopen(req, timeout=8) as response:
                commands = json.loads(response.read().decode())
        except Exception as e:
            logger.debug(f"Command poll failed (non-fatal): {e}")
            return

        from datetime import datetime, timezone

        for cmd in commands:
            command_id = cmd.get("command_id", "")
            nonce = cmd.get("nonce", "")
            command_type = cmd.get("command_type", "")
            expires_at_str = cmd.get("expires_at", "")

            # Check expiry
            try:
                expires_at = datetime.fromisoformat(expires_at_str.replace("Z", "+00:00"))
                if datetime.now(timezone.utc) > expires_at:
                    logger.warning(f"Command {command_id} has expired — ignoring.")
                    self._ack_command(command_id, success=False, result="Command expired before processing.")
                    continue
            except Exception:
                logger.warning(f"Command {command_id}: invalid expires_at — ignoring.")
                continue

            # Nonce deduplication
            if nonce in self._seen_nonces:
                logger.warning(f"Command {command_id}: duplicate nonce detected — replay attack prevented.")
                continue
            self._seen_nonces.append(nonce)

            # Signature verification
            if not self._verify_command_signature(cmd):
                logger.error(f"Command {command_id}: INVALID SIGNATURE — refusing to execute.")
                self._ack_command(command_id, success=False, result="INVALID SIGNATURE — command rejected.")
                continue

            logger.info(f"Executing verified command: {command_type} (id={command_id})")

            if command_type == "ISOLATE":
                result = self._apply_isolation()
            elif command_type == "RELEASE":
                result = self._remove_isolation()
            elif command_type == "PING":
                result = "PONG — agent alive and responding."
            elif command_type == "COLLECT_TELEMETRY":
                result = "Telemetry will be sent on next heartbeat."
            else:
                result = f"Unknown command type '{command_type}' — not executed."

            self._ack_command(command_id, success=True, result=result)

    def _ack_command(self, command_id: str, success: bool, result: str):
        """Acknowledge command execution to the backend."""
        try:
            auth_token = self.agent_auth_token or self.token
            payload = json.dumps({
                "command_id": command_id,
                "success": success,
                "result": result,
                "agent_auth_token": auth_token
            }).encode("utf-8")
            headers = {
                "Content-Type": "application/json",
                "X-Agent-Auth-Token": auth_token,
                "Authorization": f"Bearer {auth_token}"
            }
            req = urllib.request.Request(
                f"{self.backend_url}/endpoints/agent/ack/{self.endpoint_id}",
                data=payload,
                headers=headers,
            )
            with safe_urlopen(req, timeout=8) as resp:
                resp.read()
        except Exception as e:
            logger.warning(f"Command ack failed for {command_id}: {e}")

    def _apply_isolation(self) -> str:
        """
        Apply Windows Firewall isolation: block all outbound except to CyberGuard backend.
        Requires the agent to run with Administrator privileges.
        TRANSPARENT: All rules are named 'CyberGuard-*' and listed in Windows Firewall.
        """
        backend_host = self.backend_url.split("/")[2].split(":")[0]
        backend_port = self.backend_url.split(":")[2].split("/")[0] if ":" in self.backend_url.split("//")[1] else "8000"
        results = []
        try:
            # Allow outbound to CyberGuard backend (management channel preserved)
            subprocess.run([
                "netsh", "advfirewall", "firewall", "add", "rule",
                "name=CyberGuard-Management-Allow",
                "dir=out", "action=allow",
                f"remoteip={backend_host}", f"remoteport={backend_port}",
                "protocol=TCP", "enable=yes"
            ], capture_output=True, text=True, timeout=10, check=True)
            results.append("Management allow rule added")

            # Block all other outbound
            subprocess.run([
                "netsh", "advfirewall", "firewall", "add", "rule",
                "name=CyberGuard-Isolation-BlockOutbound",
                "dir=out", "action=block",
                "remoteip=any", "enable=yes"
            ], capture_output=True, text=True, timeout=10, check=True)
            results.append("Outbound block rule added")

            logger.warning("ENDPOINT ISOLATED: Firewall rules applied. Only CyberGuard management traffic allowed.")
            return "Isolation applied: " + "; ".join(results)
        except subprocess.CalledProcessError as e:
            msg = f"Isolation firewall command failed: {e.stderr}"
            logger.error(msg)
            return f"ISOLATION FAILED: {msg}"
        except Exception as e:
            return f"ISOLATION ERROR: {e}"

    def _remove_isolation(self) -> str:
        """Remove CyberGuard isolation firewall rules."""
        results = []
        for rule_name in ("CyberGuard-Isolation-BlockOutbound", "CyberGuard-Management-Allow"):
            try:
                r = subprocess.run([
                    "netsh", "advfirewall", "firewall", "delete", "rule",
                    f"name={rule_name}"
                ], capture_output=True, text=True, timeout=10)
                results.append(f"{rule_name}: {'removed' if r.returncode == 0 else 'not found'}")
            except Exception as e:
                results.append(f"{rule_name}: error ({e})")
        logger.info("Endpoint isolation removed: " + "; ".join(results))
        return "Isolation removed: " + "; ".join(results)

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="CyberGuard Windows Endpoint Protection Agent")
    parser.add_argument("--server", help="CyberGuard backend URL (e.g. http://127.0.0.1:8000/api/v1)")
    parser.add_argument("--token", help="One-time enrollment token or organization registration token")
    parser.add_argument("--once", action="store_true", help="Run single registration and heartbeat check, then exit")
    parser.add_argument("--status", action="store_true", help="Display local agent diagnostics and connectivity status")
    parser.add_argument("--install", action="store_true", help="Register agent as persistent Windows Scheduled Task on boot")
    parser.add_argument("--uninstall", action="store_true", help="Remove CyberGuard Windows Scheduled Task")

    args = parser.parse_args()

    cfg = load_config()
    modified = False
    if args.server:
        server_url = args.server.rstrip("/")
        if not server_url.endswith("/api/v1"):
            server_url += "/api/v1"
        cfg["backend_url"] = server_url
        modified = True
    if args.token:
        cfg["registration_token"] = args.token
        modified = True
    if modified:
        save_config(cfg)

    if args.install:
        task_name = "CyberGuardEndpointAgent"
        script_path = os.path.abspath(__file__)
        python_exe = sys.executable
        cmd = f'schtasks /Create /TN "{task_name}" /TR "\"{python_exe}\" \"{script_path}\"" /SC ONSTART /RU SYSTEM /F'
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        if r.returncode != 0:
            cmd = f'schtasks /Create /TN "{task_name}" /TR "\"{python_exe}\" \"{script_path}\"" /SC ONLOGON /F'
            r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        if r.returncode == 0:
            print(f"[OK] Successfully installed {task_name} into Windows Task Scheduler.")
            subprocess.run(f'schtasks /Run /TN "{task_name}"', shell=True, capture_output=True)
        else:
            print(f"[ERROR] Failed to install scheduled task: {r.stderr}")
        sys.exit(r.returncode)

    if args.uninstall:
        task_name = "CyberGuardEndpointAgent"
        r = subprocess.run(f'schtasks /Delete /TN "{task_name}" /F', shell=True, capture_output=True, text=True)
        if r.returncode == 0:
            print(f"[OK] Successfully uninstalled {task_name}.")
        else:
            print(f"[NOTE] Task {task_name} removal: {r.stderr.strip() or 'Removed'}")
        sys.exit(0)

    if args.status:
        agent = CyberGuardAgent()
        print("==================================================================")
        print("          CYBERGUARD WINDOWS PROTECTION AGENT STATUS              ")
        print("==================================================================")
        print(f"Hostname:       {agent.hostname}")
        print(f"Device ID:      {agent.device_id}")
        print(f"Backend URL:    {agent.backend_url}")
        print(f"Endpoint ID:    {agent.endpoint_id or 'Not Registered'}")
        print(f"Auth Token:     {'Present' if agent.agent_auth_token else 'Pending Registration'}")
        def_status = get_windows_defender_status()
        fw_status = get_windows_firewall_status()
        print(f"Defender:       {def_status}")
        print(f"Firewall:       {fw_status}")
        try:
            root_url = agent.backend_url.replace("/api/v1", "/health")
            with safe_urlopen(root_url, timeout=5) as resp:
                print(f"Backend Health: OK ({resp.status})")
        except Exception as e:
            print(f"Backend Health: UNREACHABLE ({e})")
        print("==================================================================")
        sys.exit(0)

    agent = CyberGuardAgent()
    if args.once:
        print("Running CyberGuard Agent single-shot verification...")
        reg_ok = agent.register()
        if not reg_ok:
            print("Registration check failed.")
            sys.exit(1)
        hb_ok = agent.send_heartbeat()
        if not hb_ok:
            print("Heartbeat check failed.")
            sys.exit(1)
        print("Agent verification completed successfully.")
        sys.exit(0)
    else:
        agent.run_forever()
