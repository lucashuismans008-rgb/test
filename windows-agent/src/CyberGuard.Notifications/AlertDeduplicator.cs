using System;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace CyberGuard.Notifications
{
    /// <summary>
    /// Prevents repeated popups for the same threat (15-minute suppression window).
    /// </summary>
    public class AlertDeduplicator
    {
        private readonly ConcurrentDictionary<string, DateTime> _seen = new();
        private readonly TimeSpan _window;

        public AlertDeduplicator(TimeSpan? window = null)
        {
            // Default 15 minutes suppression to prevent any popup spam
            _window = window ?? TimeSpan.FromMinutes(15);
        }

        /// <summary>
        /// Returns true if this alert is a duplicate and should be suppressed.
        /// </summary>
        public bool IsDuplicate(AlertMessage alert)
        {
            var key = ComputeKey(alert);
            var now = DateTime.UtcNow;

            if (_seen.TryGetValue(key, out var lastSeen) && (now - lastSeen) < _window)
                return true;

            _seen[key] = now;

            // Prune stale entries
            foreach (var entry in _seen)
            {
                if ((now - entry.Value) >= _window)
                    _seen.TryRemove(entry.Key, out _);
            }

            return false;
        }

        private static string ComputeKey(AlertMessage alert)
        {
            // Normalize path/filename and threat name for robust matching even if path casing differs
            string fileIdentifier = !string.IsNullOrWhiteSpace(alert.FileName)
                ? alert.FileName.Trim().ToLowerInvariant()
                : System.IO.Path.GetFileName(alert.FilePath ?? string.Empty).Trim().ToLowerInvariant();

            string threat = (alert.ThreatName ?? string.Empty).Trim().ToLowerInvariant();
            string hash = (alert.Sha256 ?? string.Empty).Trim().ToLowerInvariant();

            var raw = $"{fileIdentifier}|{threat}|{hash}";
            var hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
            return Convert.ToHexString(hashBytes)[..16];
        }
    }
}
