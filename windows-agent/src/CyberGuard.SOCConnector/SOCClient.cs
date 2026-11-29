using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using CyberGuard.Core;

namespace CyberGuard.SOCConnector
{
    public class SOCClient : ISOCConnector
    {
        private readonly HttpClient _http;
        private readonly string _baseUrl;
        private readonly string _enrollmentToken;
        private readonly string _secretKey;
        private readonly int _endpointId;
        private readonly string _offlineBufferPath;
        private readonly ConcurrentQueue<ThreatDetectionRecord> _offlineQueue = new();

        public SOCClient(
            string baseUrl = "https://cyberguard-api-tlur.onrender.com",
            string enrollmentToken = "",
            string secretKey = "cyberguard-edr-default-secret",
            int endpointId = 1)
        {
            _baseUrl = baseUrl.TrimEnd('/');
            _enrollmentToken = enrollmentToken;
            _secretKey = secretKey;
            _endpointId = endpointId;

            _http = new HttpClient
            {
                BaseAddress = new Uri(_baseUrl),
                Timeout = TimeSpan.FromSeconds(10)
            };

            if (!string.IsNullOrEmpty(_enrollmentToken))
            {
                _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", _enrollmentToken);
            }

            string baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            _offlineBufferPath = Path.Combine(baseDir, "CyberGuard", "offline_buffer.json");
            LoadOfflineBuffer();
        }

        public bool VerifyHmacSignature(string payload, string signatureHex)
        {
            using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(_secretKey));
            byte[] computed = hmac.ComputeHash(Encoding.UTF8.GetBytes(payload));
            string expectedHex = Convert.ToHexString(computed).ToLowerInvariant();
            return string.Equals(expectedHex, signatureHex, StringComparison.OrdinalIgnoreCase);
        }

        public async Task<bool> SendHeartbeatAsync(SecurityPosture posture)
        {
            try
            {
                var payload = new
                {
                    posture = posture,
                    timestamp = DateTime.UtcNow.ToString("o"),
                    status = "ONLINE"
                };

                var content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
                var res = await _http.PostAsync($"/api/v1/edr/endpoints/{_endpointId}/heartbeat", content);
                if (res.IsSuccessStatusCode)
                {
                    await FlushOfflineQueueAsync();
                    return true;
                }
            }
            catch
            {
                // Offline
            }
            return false;
        }

        public async Task<bool> ReportThreatAsync(ThreatDetectionRecord threat)
        {
            try
            {
                var payload = new
                {
                    file_path = threat.FilePath,
                    threat_name = threat.ThreatName,
                    engine = threat.Engine,
                    severity = threat.Severity.ToString().ToUpperInvariant(),
                    sha256 = threat.Sha256,
                    action_taken = threat.ActionTaken.ToString().ToUpperInvariant(),
                    timestamp = threat.Timestamp.ToString("o"),
                    details = threat.Details
                };

                var content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
                var res = await _http.PostAsync($"/api/v1/edr/endpoints/{_endpointId}/detections", content);
                if (res.IsSuccessStatusCode)
                {
                    return true;
                }
            }
            catch
            {
                // Network unavailable, buffer offline
            }

            _offlineQueue.Enqueue(threat);
            SaveOfflineBuffer();
            return false;
        }

        public async Task<bool> SyncQuarantineListAsync(IEnumerable<QuarantineItem> items)
        {
            try
            {
                var content = new StringContent(JsonSerializer.Serialize(items), Encoding.UTF8, "application/json");
                var res = await _http.PostAsync($"/api/v1/edr/endpoints/{_endpointId}/quarantine/sync", content);
                return res.IsSuccessStatusCode;
            }
            catch
            {
                return false;
            }
        }

        private async Task FlushOfflineQueueAsync()
        {
            while (_offlineQueue.TryDequeue(out var queued))
            {
                try
                {
                    var payload = new
                    {
                        file_path = queued.FilePath,
                        threat_name = queued.ThreatName,
                        engine = queued.Engine,
                        severity = queued.Severity.ToString().ToUpperInvariant(),
                        sha256 = queued.Sha256,
                        action_taken = queued.ActionTaken.ToString().ToUpperInvariant(),
                        timestamp = queued.Timestamp.ToString("o"),
                        details = queued.Details
                    };

                    var content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
                    await _http.PostAsync($"/api/v1/edr/endpoints/{_endpointId}/detections", content);
                }
                catch
                {
                    _offlineQueue.Enqueue(queued);
                    break;
                }
            }
            SaveOfflineBuffer();
        }

        private void LoadOfflineBuffer()
        {
            if (File.Exists(_offlineBufferPath))
            {
                try
                {
                    string json = File.ReadAllText(_offlineBufferPath);
                    var list = JsonSerializer.Deserialize<List<ThreatDetectionRecord>>(json);
                    if (list != null)
                    {
                        foreach (var item in list) _offlineQueue.Enqueue(item);
                    }
                }
                catch { }
            }
        }

        private void SaveOfflineBuffer()
        {
            try
            {
                string? dir = Path.GetDirectoryName(_offlineBufferPath);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                string json = JsonSerializer.Serialize(_offlineQueue.ToArray());
                File.WriteAllText(_offlineBufferPath, json);
            }
            catch { }
        }
    }
}
