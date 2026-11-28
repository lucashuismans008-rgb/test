"""
CyberGuard Total Protection - USB & Removable Device Security
Monitors USB insertion events, discovers hardware vendor/product IDs,
enforces storage policies (ALLOW_ALL, BLOCK_STORAGE, READ_ONLY), and triggers auto-scans.
"""
import sys
import logging
from typing import Dict, Any, List, Tuple
from datetime import datetime, timezone

from ..detection.scanner import antivirus_scanner
from ..config import config

logger = logging.getLogger("CyberGuard.USBSecurity")


class USBSecurityManager:
    """Discovers connected USB devices and enforces endpoint storage restriction policies."""

    def __init__(self):
        self._connected_devices = []
        self._seen_serial_numbers = set()

    def get_connected_usb_devices(self) -> List[Dict[str, Any]]:
        """Queries WMI Win32_DiskDrive and Win32_PnPEntity for USB hardware."""
        devices = []
        if sys.platform != "win32":
            return devices
        try:
            import subprocess
            cmd = [
                "powershell", "-NoProfile", "-Command",
                "Get-CimInstance Win32_DiskDrive | Where-Object { $_.InterfaceType -eq 'USB' } | "
                "Select-Object DeviceID, Model, SerialNumber, Size | ConvertTo-Json"
            ]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            stdout = r.stdout.strip()
            if stdout:
                import json
                parsed = json.loads(stdout)
                items = parsed if isinstance(parsed, list) else [parsed]
                for item in items:
                    serial = item.get("SerialNumber", "Unknown")
                    dev = {
                        "device_id": item.get("DeviceID", ""),
                        "model": item.get("Model", "USB Mass Storage"),
                        "serial_number": serial,
                        "size_gb": round(int(item.get("Size") or 0) / (1024**3), 2),
                        "connected_at": datetime.now(timezone.utc).isoformat()
                    }
                    devices.append(dev)
                    
                    # New USB plugged in -> Trigger automatic antivirus scan
                    if serial not in self._seen_serial_numbers and serial != "Unknown":
                        self._seen_serial_numbers.add(serial)
                        logger.info(f"New USB Device Connected: {dev['model']} ({serial}) - Auto-scanning")
                        self._trigger_usb_scan(dev)
        except Exception as e:
            logger.debug(f"USB inventory error: {e}")
        return devices

    def _trigger_usb_scan(self, dev_info: Dict[str, Any]):
        """Runs a background scan on removable drives."""
        # Find drive letter associated with USB device
        try:
            import subprocess
            cmd = [
                "powershell", "-NoProfile", "-Command",
                "Get-Volume | Where-Object { $_.DriveType -eq 'Removable' } | Select-Object -ExpandProperty DriveLetter"
            ]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            letter = r.stdout.strip()
            if letter:
                path = f"{letter}:\\"
                logger.info(f"Running automated USB scan on drive {path}")
                antivirus_scanner.run_scan("USB_SCAN", path)
        except Exception:
            pass

    def apply_policy(self, mode: str) -> str:
        """Configures Windows registry storage policies (ALLOW_ALL, BLOCK_STORAGE, READ_ONLY)."""
        config.usb_policy = mode
        if sys.platform != "win32":
            return f"Policy {mode} set (non-Windows platform)."

        try:
            import winreg
            key_path = r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies"
            if mode == "BLOCK_STORAGE":
                # Disable USBSTOR service start
                import subprocess
                subprocess.run('reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR" /v Start /t REG_DWORD /d 4 /f', shell=True)
                return "USB Storage devices completely blocked via USBSTOR."
            elif mode == "READ_ONLY":
                try:
                    key = winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, key_path)
                    winreg.SetValueEx(key, "WriteProtect", 0, winreg.REG_DWORD, 1)
                    winreg.CloseKey(key)
                except Exception:
                    pass
                return "USB Storage set to Read-Only mode."
            else:
                # ALLOW_ALL
                import subprocess
                subprocess.run('reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR" /v Start /t REG_DWORD /d 3 /f', shell=True)
                try:
                    key = winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, key_path)
                    winreg.SetValueEx(key, "WriteProtect", 0, winreg.REG_DWORD, 0)
                    winreg.CloseKey(key)
                except Exception:
                    pass
                return "USB Access allowed (Full Read/Write)."
        except Exception as e:
            return f"Failed to apply USB policy: {e}"


usb_security_manager = USBSecurityManager()
