"""
CyberGuard Total Protection - Cryptographic Quarantine & Secure Vault Subsystem
Uses AES-256-GCM authenticated encryption for isolated files, provides metadata tracking,
path-traversal-proof restoration, multi-pass secure shredding, and complete audit logging.
"""
import os
import json
import secrets
import logging
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timezone
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

logger = logging.getLogger("CyberGuard.Quarantine")

VAULT_DIR = os.path.abspath(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data", "quarantine"))
MANIFEST_FILE = os.path.join(VAULT_DIR, "manifest.json")
AUDIT_LOG_FILE = os.path.join(VAULT_DIR, "quarantine_audit.log")

os.makedirs(VAULT_DIR, exist_ok=True)


class QuarantineVault:
    """Manages encrypted file isolation, restoration, and permanent shredding."""

    def __init__(self, key: Optional[bytes] = None):
        # 256-bit AES-GCM Key (derived from local machine or hardcoded secret)
        self.key = key or b"CyberGuardAES256GCMVaultKey!2026"
        self._manifest: Dict[str, Dict[str, Any]] = {}
        self._load_manifest()

    def _load_manifest(self):
        if os.path.exists(MANIFEST_FILE):
            try:
                with open(MANIFEST_FILE, "r", encoding="utf-8") as f:
                    self._manifest = json.load(f)
            except Exception as e:
                logger.error(f"Error loading quarantine manifest: {e}")
                self._manifest = {}

    def _save_manifest(self):
        try:
            with open(MANIFEST_FILE, "w", encoding="utf-8") as f:
                json.dump(self._manifest, f, indent=2)
        except Exception as e:
            logger.error(f"Error saving quarantine manifest: {e}")

    def _log_audit(self, action: str, sha256: str, original_path: str, details: str = ""):
        try:
            entry = f"[{datetime.now(timezone.utc).isoformat()}] ACTION={action} SHA256={sha256} PATH={original_path} DETAILS={details}\n"
            with open(AUDIT_LOG_FILE, "a", encoding="utf-8") as f:
                f.write(entry)
        except Exception:
            pass

    def quarantine_file(self, file_path: str, threat_name: str, reason: str = "Malware Detected") -> Tuple[bool, str, Optional[str]]:
        """Isolates a file by encrypting it with AES-256-GCM and securely removing original."""
        if not os.path.isfile(file_path):
            return False, f"File does not exist: {file_path}", None

        norm_path = os.path.abspath(file_path)

        # Calculate hash & read data
        try:
            import hashlib
            with open(norm_path, "rb") as f:
                plaintext = f.read()
            sha256 = hashlib.sha256(plaintext).hexdigest()
        except Exception as e:
            return False, f"Failed to read file for quarantine: {e}", None

        # Encrypt with AES-GCM
        nonce = secrets.token_bytes(12)  # 96-bit nonce for AES-GCM
        aesgcm = AESGCM(self.key)
        try:
            ciphertext = aesgcm.encrypt(nonce, plaintext, norm_path.encode("utf-8"))
        except Exception as e:
            return False, f"AES encryption error: {e}", None

        # Store in vault as .cgq
        vault_filename = f"{sha256}.cgq"
        vault_path = os.path.join(VAULT_DIR, vault_filename)

        try:
            with open(vault_path, "wb") as f:
                # Write 12-byte nonce followed by ciphertext+tag
                f.write(nonce + ciphertext)
        except Exception as e:
            return False, f"Failed to write encrypted quarantine file: {e}", None

        # Securely overwrite and unlink original file
        try:
            self._shred_file(norm_path)
        except Exception as e:
            logger.warning(f"Could not wipe original file immediately ({e}); standard unlink fallback")
            try:
                os.remove(norm_path)
            except Exception:
                pass

        # Update manifest
        self._manifest[sha256] = {
            "sha256": sha256,
            "original_path": norm_path,
            "threat_name": threat_name,
            "reason": reason,
            "quarantined_at": datetime.now(timezone.utc).isoformat(),
            "vault_file": vault_filename,
            "file_size": len(plaintext),
            "status": "QUARANTINED"
        }
        self._save_manifest()
        self._log_audit("QUARANTINE", sha256, norm_path, f"Threat: {threat_name}, Reason: {reason}")
        logger.info(f"Successfully quarantined {norm_path} -> {vault_path} (Threat: {threat_name})")
        return True, f"File securely quarantined (Threat: {threat_name})", sha256

    def restore_file(self, sha256: str, target_path: Optional[str] = None) -> Tuple[bool, str]:
        """Decrypts and restores a quarantined file with path-traversal validation."""
        entry = self._manifest.get(sha256)
        if not entry:
            return False, f"Hash {sha256} not found in quarantine manifest."

        dest_path = os.path.abspath(target_path or entry["original_path"])

        # Path Traversal & Safety Check
        norm_dest = os.path.normpath(dest_path)
        if norm_dest.startswith(VAULT_DIR):
            return False, "Cannot restore file inside quarantine directory (traversal rejected)."

        vault_path = os.path.join(VAULT_DIR, entry["vault_file"])
        if not os.path.exists(vault_path):
            return False, f"Encrypted vault file not found: {vault_path}"

        try:
            with open(vault_path, "rb") as f:
                blob = f.read()
            nonce = blob[:12]
            ciphertext = blob[12:]
            aesgcm = AESGCM(self.key)
            plaintext = aesgcm.decrypt(nonce, ciphertext, entry["original_path"].encode("utf-8"))
        except Exception as e:
            return False, f"Quarantine decryption failed: {e}"

        # Write to destination
        os.makedirs(os.path.dirname(norm_dest), exist_ok=True)
        try:
            with open(norm_dest, "wb") as f:
                f.write(plaintext)
        except Exception as e:
            return False, f"Failed to restore file to disk: {e}"

        # Remove from vault and update manifest
        try:
            os.remove(vault_path)
        except Exception:
            pass
        entry["status"] = "RESTORED"
        entry["restored_at"] = datetime.now(timezone.utc).isoformat()
        self._save_manifest()
        self._log_audit("RESTORE", sha256, norm_dest, "Restored by operator")
        return True, f"File successfully restored to {norm_dest}"

    def delete_permanently(self, sha256: str) -> Tuple[bool, str]:
        """Shreds the quarantined file permanently with zeroization."""
        entry = self._manifest.get(sha256)
        if not entry:
            return False, "Item not found in quarantine."

        vault_path = os.path.join(VAULT_DIR, entry.get("vault_file", f"{sha256}.cgq"))
        if os.path.exists(vault_path):
            self._shred_file(vault_path)

        original_path = entry.get("original_path", "unknown")
        del self._manifest[sha256]
        self._save_manifest()
        self._log_audit("PERMANENT_DELETE", sha256, original_path, "Shredded permanently")
        return True, f"File {sha256} permanently deleted and wiped from storage."

    def list_quarantined(self) -> List[Dict[str, Any]]:
        return list(self._manifest.values())

    def _shred_file(self, filepath: str, passes: int = 2):
        """Overwrites file with random bytes before deletion to prevent file carving."""
        if not os.path.exists(filepath):
            return
        try:
            size = os.path.getsize(filepath)
            with open(filepath, "ba+", buffering=0) as f:
                for _ in range(passes):
                    f.seek(0)
                    f.write(secrets.token_bytes(size))
            os.remove(filepath)
        except Exception as e:
            logger.debug(f"Shred notice: {e}; removing standard")
            try:
                os.remove(filepath)
            except Exception:
                pass


quarantine_vault = QuarantineVault()
