using System;
using System.Collections.Concurrent;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using CyberGuard.Core;

namespace CyberGuard.ThreatIntelligence
{
    public class VTReputationResult
    {
        public bool IsMalicious { get; set; }
        public int MaliciousCount { get; set; }
        public int TotalEngines { get; set; }
        public string SuggestedLabel { get; set; } = string.Empty;
        public string RawDetails { get; set; } = string.Empty;
    }

    public class VirusTotalClient
    {
        private const string DefaultApiKey = "2bb96be143d1e5d36f31aef222acc1e3464f38523040ec0f9b40fc1bacb95a27";
        private readonly string _apiKey;
        private readonly HttpClient _http;
        private readonly ConcurrentDictionary<string, VTReputationResult> _cache = new(StringComparer.OrdinalIgnoreCase);

        public VirusTotalClient(string? apiKey = null)
        {
            _apiKey = string.IsNullOrWhiteSpace(apiKey) ? DefaultApiKey : apiKey.Trim();
            _http = new HttpClient
            {
                BaseAddress = new Uri("https://www.virustotal.com/api/v3/"),
                Timeout = TimeSpan.FromSeconds(6)
            };
            _http.DefaultRequestHeaders.Add("x-apikey", _apiKey);
        }

        public async Task<VTReputationResult?> CheckHashAsync(string sha256, CancellationToken ct = default)
        {
            if (string.IsNullOrWhiteSpace(sha256) || sha256.Length != 64)
                return null;

            string normalizedHash = sha256.ToLowerInvariant();

            // Cache check
            if (_cache.TryGetValue(normalizedHash, out var cached))
                return cached;

            try
            {
                using var response = await _http.GetAsync($"files/{normalizedHash}", ct);

                if (response.StatusCode == System.Net.HttpStatusCode.NotFound)
                {
                    // Hash not seen on VT yet -> clean/unknown
                    var cleanResult = new VTReputationResult { IsMalicious = false };
                    _cache[normalizedHash] = cleanResult;
                    return cleanResult;
                }

                if (!response.IsSuccessStatusCode)
                {
                    // Rate limit or server error: fail open without blocking local scan
                    return null;
                }

                using var stream = await response.Content.ReadAsStreamAsync(ct);
                using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct);

                var root = doc.RootElement;
                if (!root.TryGetProperty("data", out var dataProp))
                    return null;

                if (!dataProp.TryGetProperty("attributes", out var attrProp))
                    return null;

                int malicious = 0;
                int harmless = 0;
                int undetected = 0;
                int suspicious = 0;

                if (attrProp.TryGetProperty("last_analysis_stats", out var stats))
                {
                    stats.TryGetProperty("malicious", out var mProp);
                    stats.TryGetProperty("suspicious", out var sProp);
                    stats.TryGetProperty("harmless", out var hProp);
                    stats.TryGetProperty("undetected", out var uProp);

                    malicious = mProp.GetInt32();
                    suspicious = sProp.GetInt32();
                    harmless = hProp.GetInt32();
                    undetected = uProp.GetInt32();
                }

                string label = "GenericThreat";
                if (attrProp.TryGetProperty("popular_threat_classification", out var popClass))
                {
                    if (popClass.TryGetProperty("suggested_threat_label", out var labelProp) && labelProp.ValueKind == JsonValueKind.String)
                    {
                        label = labelProp.GetString() ?? "GenericThreat";
                    }
                }
                else if (attrProp.TryGetProperty("meaningful_name", out var nameProp) && nameProp.ValueKind == JsonValueKind.String)
                {
                    label = nameProp.GetString() ?? "GenericThreat";
                }

                int total = malicious + suspicious + harmless + undetected;
                bool isMal = malicious >= 2; // threshold of 2+ vendors

                var result = new VTReputationResult
                {
                    IsMalicious = isMal,
                    MaliciousCount = malicious,
                    TotalEngines = total,
                    SuggestedLabel = label,
                    RawDetails = $"VirusTotal: {malicious}/{total} security engines flagged malicious"
                };

                _cache[normalizedHash] = result;
                return result;
            }
            catch
            {
                // Network unavailable or timeout -> return null to let local heuristics proceed
                return null;
            }
        }

        public async Task<ThreatDetectionRecord?> ScanFileWithVirusTotalAsync(string filePath, byte[]? preloadedData = null, CancellationToken ct = default)
        {
            try
            {
                string hash;
                if (preloadedData != null && preloadedData.Length > 0)
                {
                    hash = Convert.ToHexString(SHA256.HashData(preloadedData)).ToLowerInvariant();
                }
                else
                {
                    if (!System.IO.File.Exists(filePath)) return null;
                    using var fs = System.IO.File.OpenRead(filePath);
                    hash = Convert.ToHexString(await SHA256.HashDataAsync(fs, ct)).ToLowerInvariant();
                }

                var vt = await CheckHashAsync(hash, ct);
                if (vt != null && vt.IsMalicious)
                {
                    return new ThreatDetectionRecord
                    {
                        FilePath = filePath,
                        ThreatName = $"VirusTotal:{vt.SuggestedLabel}",
                        Severity = vt.MaliciousCount >= 5 ? ThreatSeverity.Critical : ThreatSeverity.High,
                        Engine = "VirusTotal-CloudAPI",
                        Sha256 = hash,
                        ActionTaken = ResponseAction.Quarantine,
                        Details = vt.RawDetails
                    };
                }
            }
            catch { }

            return null;
        }
    }
}
