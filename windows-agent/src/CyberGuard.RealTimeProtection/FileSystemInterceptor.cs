using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using CyberGuard.Core;

namespace CyberGuard.RealTimeProtection
{
    public class FileSystemInterceptor : IRealTimeInterceptor, IDisposable
    {
        private readonly IScannerEngine _scanner;
        private readonly IQuarantineVault _quarantine;
        private readonly List<FileSystemWatcher> _watchers = new();
        private readonly ConcurrentDictionary<string, DateTime> _recentlyProcessed = new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, DateTime> _quarantinedOrBlocked = new(StringComparer.OrdinalIgnoreCase);
        private readonly Timer _cleanupTimer;
        private bool _isRunning;

        public event EventHandler<ThreatDetectionRecord>? ThreatDetected;
        public bool IsRunning => _isRunning;

        public FileSystemInterceptor(IScannerEngine scanner, IQuarantineVault quarantine)
        {
            _scanner = scanner;
            _quarantine = quarantine;
            _cleanupTimer = new Timer(_ => CleanCache(), null, TimeSpan.FromMinutes(2), TimeSpan.FromMinutes(2));
        }

        public void Start()
        {
            if (_isRunning) return;

            var pathsToMonitor = new List<string>
            {
                Path.GetTempPath(),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory)
            };

            foreach (var path in pathsToMonitor)
            {
                if (Directory.Exists(path))
                {
                    try
                    {
                        var watcher = new FileSystemWatcher(path)
                        {
                            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                            IncludeSubdirectories = true,
                            EnableRaisingEvents = true
                        };

                        watcher.Created += OnFileEvent;
                        watcher.Changed += OnFileEvent;
                        watcher.Renamed += OnRenamedEvent;

                        _watchers.Add(watcher);
                    }
                    catch { }
                }
            }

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

        private void OnRenamedEvent(object sender, RenamedEventArgs e)
        {
            QueueScan(e.FullPath);
        }

        private void OnFileEvent(object sender, FileSystemEventArgs e)
        {
            QueueScan(e.FullPath);
        }

        private void QueueScan(string filePath)
        {
            // If this file has already been flagged/quarantined recently, suppress to prevent notification spam
            if (_quarantinedOrBlocked.ContainsKey(filePath))
                return;

            // Debounce within 3 seconds
            DateTime now = DateTime.UtcNow;
            if (_recentlyProcessed.TryGetValue(filePath, out var lastTime))
            {
                if ((now - lastTime).TotalSeconds < 3)
                    return;
            }
            _recentlyProcessed[filePath] = now;

            _ = Task.Run(async () =>
            {
                // Small sleep to ensure write handle closed
                await Task.Delay(300);
                if (!File.Exists(filePath)) return;

                try
                {
                    var threat = await _scanner.ScanFileAsync(filePath);
                    if (threat != null)
                    {
                        // Mark as quarantined/blocked immediately so subsequent events are silenced
                        _quarantinedOrBlocked[filePath] = DateTime.UtcNow;

                        // Quarantine immediately
                        try
                        {
                            await _quarantine.QuarantineFileAsync(filePath, threat.ThreatName, threat.Sha256);
                            threat.ActionTaken = ResponseAction.Quarantine;
                        }
                        catch
                        {
                            threat.ActionTaken = ResponseAction.Block;
                        }

                        ThreatDetected?.Invoke(this, threat);
                    }
                }
                catch { }
            });
        }

        private void CleanCache()
        {
            var cutoffRecent = DateTime.UtcNow.AddMinutes(-5);
            foreach (var kvp in _recentlyProcessed)
            {
                if (kvp.Value < cutoffRecent)
                {
                    _recentlyProcessed.TryRemove(kvp.Key, out _);
                }
            }

            var cutoffBlocked = DateTime.UtcNow.AddHours(-1);
            foreach (var kvp in _quarantinedOrBlocked)
            {
                if (kvp.Value < cutoffBlocked)
                {
                    _quarantinedOrBlocked.TryRemove(kvp.Key, out _);
                }
            }
        }

        public void Dispose()
        {
            Stop();
            _cleanupTimer?.Dispose();
        }
    }
}
