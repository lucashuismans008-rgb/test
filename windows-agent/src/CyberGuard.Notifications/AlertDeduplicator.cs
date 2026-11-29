using System;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace CyberGuard.Notifications
{
    /// <summary>
    /// Prevents repeated popups for the same threat within a 60-second deduplication window.
    /// </summary>
    public class AlertDeduplicator
    {
        private readonly ConcurrentDictionary<string, DateTime> _seen = new();
        private readonly TimeSpan _window;

        public AlertDeduplicator(TimeSpan? window = null)
        {
            _window = window ?? TimeSpan.FromSeconds(60);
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

            // Prune stale entries periodically
            foreach (var entry in _seen)
                if ((now - entry.Value) >= _window)
                    _seen.TryRemove(entry.Key, out _);

            return false;
        }

        private static string ComputeKey(AlertMessage alert)
        {
            var raw = $"{alert.Sha256}|{alert.FilePath}|{alert.ThreatName}";
            var hash = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
            return Convert.ToHexString(hash)[..16];
        }
    }
}
