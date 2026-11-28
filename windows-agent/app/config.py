"""
CyberGuard Total Protection - Configuration & Cache System
"""
import os
import json
import logging
from typing import Dict, Any, List, Set

logger = logging.getLogger("CyberGuard.Config")

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DATA_DIR = os.path.join(BASE_DIR, "data")
QUARANTINE_DIR = os.path.join(DATA_DIR, "quarantine")
SIGNATURES_DIR = os.path.join(DATA_DIR, "signatures")
CACHE_FILE = os.path.join(DATA_DIR, "hash_cache.json")
EXCLUSIONS_FILE = os.path.join(DATA_DIR, "exclusions.json")

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(QUARANTINE_DIR, exist_ok=True)
os.makedirs(SIGNATURES_DIR, exist_ok=True)


class SecurityConfig:
    """Central configuration for CyberGuard Antivirus & EDR."""
    
    def __init__(self):
        self.realtime_protection_enabled: bool = True
        self.ransomware_shield_enabled: bool = True
        self.behavioral_monitoring_enabled: bool = True
        self.network_protection_enabled: bool = True
        self.usb_protection_enabled: bool = True
        self.usb_policy: str = "ALLOW_ALL"  # ALLOW_ALL, BLOCK_STORAGE, READ_ONLY
        self.privacy_guard_enabled: bool = True
        self.exploit_protection_enabled: bool = True
        
        # Performance & limits
        self.max_scan_file_size_mb: int = 150
        self.scan_archive_max_depth: int = 3
        self.scan_threads: int = 4
        self.cpu_limit_percent: int = 50
        self.quarantine_encryption_key: bytes = b"CyberGuardSecureKeyAES256GCM!#26"
        
        # Exclusions
        self.excluded_paths: Set[str] = set()
        self.excluded_extensions: Set[str] = {".tmp", ".log"}
        self.excluded_processes: Set[str] = {"CyberGuardAntivirus.exe", "agent.py"}
        
        self.load_exclusions()

    def load_exclusions(self):
        if os.path.exists(EXCLUSIONS_FILE):
            try:
                with open(EXCLUSIONS_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.excluded_paths = set(data.get("paths", []))
                    self.excluded_extensions.update(data.get("extensions", []))
                    self.excluded_processes.update(data.get("processes", []))
            except Exception as e:
                logger.error(f"Failed to load exclusions: {e}")

    def save_exclusions(self):
        try:
            with open(EXCLUSIONS_FILE, "w", encoding="utf-8") as f:
                json.dump({
                    "paths": list(self.excluded_paths),
                    "extensions": list(self.excluded_extensions),
                    "processes": list(self.excluded_processes)
                }, f, indent=2)
        except Exception as e:
            logger.error(f"Failed to save exclusions: {e}")

    def is_excluded(self, file_path: str) -> bool:
        norm = os.path.normpath(file_path).lower()
        ext = os.path.splitext(norm)[1].lower()
        if ext in self.excluded_extensions:
            return True
        for p in self.excluded_paths:
            if norm.startswith(os.path.normpath(p).lower()):
                return True
        return False


class FileHashCache:
    """High-performance caching of scanned clean file hashes to minimize I/O and CPU overhead."""
    
    def __init__(self):
        self._cache: Dict[str, Dict[str, Any]] = {}
        self.load()

    def load(self):
        if os.path.exists(CACHE_FILE):
            try:
                with open(CACHE_FILE, "r", encoding="utf-8") as f:
                    self._cache = json.load(f)
            except Exception:
                self._cache = {}

    def save(self):
        try:
            with open(CACHE_FILE, "w", encoding="utf-8") as f:
                json.dump(self._cache, f)
        except Exception:
            pass

    def is_clean(self, filepath: str, sha256: str, mtime: float) -> bool:
        entry = self._cache.get(filepath)
        if entry:
            if entry.get("sha256") == sha256 and entry.get("mtime") == mtime and entry.get("clean") is True:
                return True
        return False

    def mark_clean(self, filepath: str, sha256: str, mtime: float):
        self._cache[filepath] = {
            "sha256": sha256,
            "mtime": mtime,
            "clean": True
        }
        if len(self._cache) > 20000:
            # Prune oldest
            keys = list(self._cache.keys())[:5000]
            for k in keys:
                del self._cache[k]

    def invalidate(self, filepath: str):
        self._cache.pop(filepath, None)


config = SecurityConfig()
hash_cache = FileHashCache()
