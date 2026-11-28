"""
CyberGuard Total Protection - Real-Time File System Monitor
Uses Windows file system notifications (via watchdog/ReadDirectoryChangesW) to scan files
immediately upon creation or modification, with automatic quarantine on threat discovery.
"""
import os
import sys
import time
import logging
from typing import Set, Optional
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileCreatedEvent, FileModifiedEvent

from ..detection.scanner import antivirus_scanner
from ..core.autonomous_response import autonomous_response_engine
from ..core.engine import security_engine
from ..config import config

logger = logging.getLogger("CyberGuard.RealTimeFS")


class RealTimeSecurityEventHandler(FileSystemEventHandler):
    """Processes file system events with debouncing and dispatch to antivirus scanner."""

    def __init__(self):
        super().__init__()
        self._processed_timestamps = {}

    def on_created(self, event):
        if not event.is_directory:
            self._handle_file(event.src_path, "CREATE")

    def on_modified(self, event):
        if not event.is_directory:
            self._handle_file(event.src_path, "MODIFY")

    def _handle_file(self, file_path: str, action: str):
        if not config.realtime_protection_enabled:
            return

        # Debounce rapid multiple events on same file
        now = time.time()
        last = self._processed_timestamps.get(file_path, 0)
        if now - last < 0.5:
            return
        self._processed_timestamps[file_path] = now

        # Prune timestamp cache
        if len(self._processed_timestamps) > 2000:
            self._processed_timestamps.clear()

        try:
            # Let file handle close completely before scanning
            time.sleep(0.05)
            threat = antivirus_scanner.scan_file(file_path)
            security_engine.stats["files_scanned_realtime"] += 1
            if threat:
                logger.warning(f"REAL-TIME THREAT DETECTED: {threat.threat_name} in {file_path}")
                security_engine.stats["threats_blocked"] += 1
                autonomous_response_engine.evaluate_and_respond(
                    threat_name=threat.threat_name,
                    severity=threat.severity,
                    confidence=threat.confidence,
                    file_path=file_path,
                    details=threat.details
                )
        except Exception as e:
            logger.debug(f"Real-time scan event notice: {e}")


class RealTimeFileSystemMonitor:
    """Manages filesystem watchers over key user and system directories."""

    def __init__(self):
        self._observer: Optional[Observer] = None
        self._is_active = False

    def start(self):
        if self._is_active:
            return
        self._observer = Observer()
        handler = RealTimeSecurityEventHandler()

        # Watch standard high-risk directories
        watch_dirs = []
        user_prof = os.environ.get("USERPROFILE")
        if user_prof:
            for sub in ["Downloads", "Desktop", "AppData\\Local\\Temp"]:
                p = os.path.join(user_prof, sub)
                if os.path.exists(p):
                    watch_dirs.append(p)

        temp_dir = os.environ.get("TEMP")
        if temp_dir and os.path.exists(temp_dir) and temp_dir not in watch_dirs:
            watch_dirs.append(temp_dir)

        # Fallback to C:\Users or current directory if no userprofile
        if not watch_dirs:
            watch_dirs = [os.getcwd()]

        for d in watch_dirs:
            try:
                self._observer.schedule(handler, path=d, recursive=True)
                logger.info(f"Real-Time Protection active on: {d}")
            except Exception as e:
                logger.warning(f"Could not attach real-time watcher to {d}: {e}")

        try:
            self._observer.start()
            self._is_active = True
        except Exception as e:
            logger.error(f"Failed to start filesystem observer: {e}")

    def stop(self):
        if self._observer and self._is_active:
            try:
                self._observer.stop()
                self._observer.join(timeout=3)
            except Exception:
                pass
            self._is_active = False


realtime_fs_monitor = RealTimeFileSystemMonitor()
