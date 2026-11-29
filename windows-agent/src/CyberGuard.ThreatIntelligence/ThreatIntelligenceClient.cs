using System;
using System.Collections.Concurrent;
using System.Threading.Tasks;

namespace CyberGuard.ThreatIntelligence
{
    public class ThreatIntelligenceClient
    {
        private readonly ConcurrentDictionary<string, bool> _reputationCache = new();

        public Task<bool> IsMaliciousHashAsync(string sha256)
        {
            if (_reputationCache.TryGetValue(sha256, out bool isMalicious))
            {
                return Task.FromResult(isMalicious);
            }
            return Task.FromResult(false);
        }

        public void AddToCache(string indicator, bool isMalicious)
        {
            _reputationCache[indicator] = isMalicious;
        }
    }
}
