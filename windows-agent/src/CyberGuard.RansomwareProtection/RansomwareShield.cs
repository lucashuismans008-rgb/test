using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using CyberGuard.Core;

namespace CyberGuard.RansomwareProtection
{
    public class RansomwareShield : IRansomwareShield, IDisposable
    {
        private readonly List<HoneypotCanaryItem> _canaries = new();
        private readonly List<FileSystemWatcher> _watchers = new();
        private readonly ConcurrentQueue<DateTime> _recentModifications = new();
        private readonly object _lock = new();
        private DateTime _lastBurstAlert = DateTime.MinValue;
        private bool _isRunning;

        public event EventHandler<ThreatDetectionRecord>? ThreatDetected;
        public bool IsRunning => _isRunning;

        public IReadOnlyList<HoneypotCanaryItem> GetCanaries() => _canaries.AsReadOnly();

        public void Start()
        {
            if (_isRunning) return;

            DeployHoneypots();
            StartMonitoring();
            _isRunning = true;
        }

        public void Stop()
        {
            if (!_isRunning) return;
            foreach (var w in _watchers)
            {
                w.EnableRaisingEvents = false;
                w.Dispose();
            }
            _watchers.Clear();
            _isRunning = false;
        }

        private void DeployHoneypots()
        {
            string docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);

            var targets = new[] { docs, desktop };

            foreach (var target in targets)
            {
                if (!Directory.Exists(target)) continue;

                string canaryFile = Path.Combine(target, "~$CyberGuard_Canary_Doc.docx");
                try
                {
                    if (!File.Exists(canaryFile))
                    {
                        byte[] dummyContent = Encoding.UTF8.GetBytes("CyberGuard-Autonomous-AntiRansomware-Canary-Payload-V2");
                        File.WriteAllBytes(canaryFile, dummyContent);
                        // Make hidden
                        File.SetAttributes(canaryFile, FileAttributes.Hidden | FileAttributes.Archive);
                    }

                    byte[] data = File.ReadAllBytes(canaryFile);
                    string hash = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

                    _canaries.Add(new HoneypotCanaryItem
                    {
                        Path = canaryFile,
                        ExpectedSha256 = hash,
                        CreatedAt = DateTime.UtcNow,
                        IsTampered = false
                    });
                }
                catch { }
            }
        }

        private void StartMonitoring()
        {
            foreach (var canary in _canaries)
            {
                string? dir = Path.GetDirectoryName(canary.Path);
                if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) continue;

                try
                {
                    var watcher = new FileSystemWatcher(dir, Path.GetFileName(canary.Path))
                    {
                        NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                        EnableRaisingEvents = true
                    };

                    watcher.Changed += (s, e) => OnCanaryTampered(canary, e.FullPath, "MODIFIED");
                    watcher.Deleted += (s, e) => OnCanaryTampered(canary, e.FullPath, "DELETED");
                    watcher.Renamed += (s, e) => OnCanaryTampered(canary, e.FullPath, "RENAMED");

                    _watchers.Add(watcher);
                }
                catch { }
            }
        }

        private void OnCanaryTampered(HoneypotCanaryItem item, string path, string action)
        {
            lock (_lock)
            {
                if (item.IsTampered) return;
                item.IsTampered = true;
            }

            var threat = new ThreatDetectionRecord
            {
                FilePath = path,
                ThreatName = "Ransomware:Win32/CanaryTrapTriggered",
                Severity = ThreatSeverity.Critical,
                Engine = "RansomwareShield",
                ActionTaken = ResponseAction.IsolateHost,
                Details = $"High-confidence ransomware attack: Honeypot canary file {action} at {path}."
            };

            ThreatDetected?.Invoke(this, threat);
        }

        public void RecordModification()
        {
            DateTime now = DateTime.UtcNow;
            _recentModifications.Enqueue(now);

            // Clean older than 3 seconds
            while (_recentModifications.TryPeek(out var oldest) && (now - oldest).TotalSeconds > 3)
            {
                _recentModifications.TryDequeue(out _);
            }

            // Burst check: > 15 file operations in 3 seconds (with 5-minute cooldown to prevent spam)
            if (_recentModifications.Count > 15 && (now - _lastBurstAlert).TotalMinutes >= 5)
            {
                _lastBurstAlert = now;
                var threat = new ThreatDetectionRecord
                {
                    FilePath = "C:\\Windows\\System32\\ntdll.dll",
                    ThreatName = "Ransomware:Win32/MassEncryptionBurst",
                    Severity = ThreatSeverity.Critical,
                    Engine = "RansomwareShield",
                    ActionTaken = ResponseAction.TerminateProcess,
                    Details = $"Mass file modification burst detected ({_recentModifications.Count} modifications in 3s)."
                };
                ThreatDetected?.Invoke(this, threat);
            }
        }

        public void Dispose()
        {
            Stop();
        }
    }
}
