"""
CyberGuard Total Protection - Anti-Tamper & Service Self-Protection
Enforces configuration file integrity, protects local credentials, validates cryptographic
signatures on management commands, and provides watchdog health monitoring.
"""
import os
import sys
import json
import hmac
import hashlib
import logging
from typing import Dict, Any, Optional

logger = logging.getLogger("CyberGuard.AntiTamper")


class AntiTamperGuard:
    """Provides defensive mechanisms to protect the CyberGuard agent from tampering."""

    def __init__(self, config_path: Optional[str] = None):
        self.config_path = config_path or os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "config.json"
        )
        self._expected_config_hash: Optional[str] = None
        self._compute_initial_hash()

    def _compute_initial_hash(self):
        if os.path.exists(self.config_path):
            try:
                with open(self.config_path, "rb") as f:
                    self._expected_config_hash = hashlib.sha256(f.read()).hexdigest()
            except Exception:
                pass

    def verify_config_integrity(self) -> bool:
        """Checks if config.json has been modified unexpectedly."""
        if not os.path.exists(self.config_path) or not self._expected_config_hash:
            return True
        try:
            with open(self.config_path, "rb") as f:
                current_hash = hashlib.sha256(f.read()).hexdigest()
            if current_hash != self._expected_config_hash:
                logger.warning("ANTI-TAMPER ALERT: Agent config.json was altered on disk!")
                return False
            return True
        except Exception:
            return False

    def update_config_hash(self):
        """Updates baseline hash when legitimate changes occur."""
        self._compute_initial_hash()

    def verify_command_signature(self, cmd_data: Dict[str, Any], secret_key: str) -> bool:
        """Verifies HMAC-SHA256 signature on management commands from central SOC."""
        try:
            canonical = json.dumps({
                "command_id": cmd_data["command_id"],
                "command_type": cmd_data["command_type"],
                "endpoint_id": cmd_data["endpoint_id"],
                "expires_at": cmd_data["expires_at"],
                "issued_at": cmd_data["issued_at"],
                "nonce": cmd_data["nonce"],
                "payload": cmd_data.get("payload") or {},
            }, sort_keys=True, separators=(",", ":"))
            expected_sig = hmac.new(secret_key.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
            return hmac.compare_digest(expected_sig, cmd_data.get("signature", ""))
        except Exception as e:
            logger.error(f"Command signature verification error: {e}")
            return False


anti_tamper_guard = AntiTamperGuard()
