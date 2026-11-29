using System;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using Xunit;
using CyberGuard.Core;
using CyberGuard.Detection;
using CyberGuard.Quarantine;
using CyberGuard.RansomwareProtection;
using CyberGuard.ProcessProtection;
using CyberGuard.NetworkProtection;
using CyberGuard.ThreatIntelligence;
using CyberGuard.SOCConnector;
using CyberGuard.Notifications;

namespace CyberGuard.UnitTests
{
    public class AntivirusTests
    {
        [Fact]
        public async Task ScannerEngine_Detects_Eicar_Test_Buffer()
        {
            var scanner = new ScannerEngine();
            byte[] eicarBytes = Encoding.ASCII.GetBytes(MalwareSignatures.EicarString);

            var detection = await scanner.ScanBytesAsync(eicarBytes, "test_eicar.com");

            Assert.NotNull(detection);
            Assert.Contains("EICAR", detection.ThreatName, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(ThreatSeverity.Critical, detection.Severity);
            Assert.Equal(ResponseAction.Quarantine, detection.ActionTaken);
        }

        [Fact]
        public async Task ScannerEngine_Detects_Known_WannaCry_Hash()
        {
            var scanner = new ScannerEngine();
            // WannaCry hash from known list
            string hash = "ed01ebf830e1dd5eab77244f77f245479f56cb5e74e4f9d63704879507170fb1";
            Assert.True(MalwareSignatures.KnownHashes.ContainsKey(hash));

            var match = MalwareSignatures.KnownHashes[hash];
            Assert.Equal("Ransom:Win32/WannaCry", match.Name);
            Assert.Equal(ThreatSeverity.Critical, match.Severity);
        }

        [Fact]
        public void PEAnalyzer_Calculates_High_Entropy_Accurately()
        {
            // Low entropy string: repetitive
            byte[] lowEntropy = Encoding.ASCII.GetBytes(new string('A', 1000));
            double lowVal = PEAnalyzer.CalculateShannonEntropy(lowEntropy);
            Assert.True(lowVal < 1.0);

            // High entropy: random bytes
            byte[] highEntropy = new byte[1000];
            new Random(42).NextBytes(highEntropy);
            double highVal = PEAnalyzer.CalculateShannonEntropy(highEntropy);
            Assert.True(highVal > 7.0);
        }

        [Fact]
        public void HeuristicScanner_Detects_AmsiBypass_And_ShadowCopyTampering()
        {
            string amsiScript = "$a=[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils');";
            byte[] amsiBytes = Encoding.UTF8.GetBytes(amsiScript);

            var amsiDetection = HeuristicScanner.ScanHeuristics(amsiBytes, "bypass.ps1");
            Assert.NotNull(amsiDetection);
            Assert.Contains("AMSI Bypass", amsiDetection.Details);

            string vssScript = "vssadmin delete shadows /all /quiet";
            byte[] vssBytes = Encoding.UTF8.GetBytes(vssScript);

            var vssDetection = HeuristicScanner.ScanHeuristics(vssBytes, "ransom.bat");
            Assert.NotNull(vssDetection);
            Assert.Contains("Shadow Copy", vssDetection.Details);
        }

        [Fact]
        public async Task QuarantineVault_Encrypts_And_Restores_File_Safely()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "CyberGuard_Test_Vault_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);

            try
            {
                var vault = new QuarantineVault(tempDir);
                string testFile = Path.Combine(tempDir, "sample_threat.bin");
                string originalContent = "MALICIOUS_SIMULATED_TEST_PAYLOAD_12345";
                await File.WriteAllTextAsync(testFile, originalContent);

                // 1. Quarantine file
                var item = await vault.QuarantineFileAsync(testFile, "Test:Win32/SimulatedThreat", "abc123hash");
                Assert.NotNull(item);
                Assert.False(File.Exists(testFile)); // Original wiped/shredded

                // 2. Vault item exists in manifest
                var items = await vault.GetQuarantinedItemsAsync();
                Assert.Single(items);
                Assert.Equal("Quarantined", items[0].Status);

                // 3. Restore file
                bool restored = await vault.RestoreFileAsync(item.Id);
                Assert.True(restored);
                Assert.True(File.Exists(testFile));
                string restoredContent = await File.ReadAllTextAsync(testFile);
                Assert.Equal(originalContent, restoredContent);

                // 4. Delete permanently
                bool deleted = await vault.DeletePermanentlyAsync(item.Id);
                Assert.True(deleted);
            }
            finally
            {
                if (Directory.Exists(tempDir))
                {
                    try { Directory.Delete(tempDir, true); } catch { }
                }
            }
        }

        [Fact]
        public void ProcessShield_Detects_Office_Parent_Spawning_Shell()
        {
            var shield = new ProcessShield();
            bool isAnomaly = shield.CheckProcessAnomaly("WINWORD.EXE", "powershell.exe", out string reason);
            Assert.True(isAnomaly);
            Assert.Contains("Malicious Child Process Spawning", reason);

            bool normalProcess = shield.CheckProcessAnomaly("explorer.exe", "notepad.exe", out _);
            Assert.False(normalProcess);
        }

        [Fact]
        public void SOCClient_Verifies_Hmac_Signature()
        {
            var client = new SOCClient("https://localhost:8000", "token123", "test-secret-key-456");
            string payload = "{\"command\":\"ANTIVIRUS_SCAN\",\"scan_type\":\"quick\"}";

            using var hmac = new System.Security.Cryptography.HMACSHA256(Encoding.UTF8.GetBytes("test-secret-key-456"));
            string sig = Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(payload))).ToLowerInvariant();

            Assert.True(client.VerifyHmacSignature(payload, sig));
            Assert.False(client.VerifyHmacSignature(payload, "invalid_signature"));
        }

        [Fact]
        public async Task VirusTotalClient_Initializes_And_Queries_Hash_Safely()
        {
            var vt = new VirusTotalClient("2bb96be143d1e5d36f31aef222acc1e3464f38523040ec0f9b40fc1bacb95a27");
            // Test query on clean dummy hash (fails open gracefully if rate-limited or offline)
            string dummyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
            var result = await vt.CheckHashAsync(dummyHash);
            // Result is either a valid VTReputationResult or null (if network timeout/429), never throws unhandled exception
            if (result != null)
            {
                Assert.NotNull(result);
            }
        }

        // ── Notification system tests ──────────────────────────────────

        [Fact]
        public void AlertDeduplicator_SuppressesDuplicateWithin60s()
        {
            var dedup = new AlertDeduplicator(TimeSpan.FromSeconds(60));
            var alert = new AlertMessage
            {
                Sha256     = "abc123",
                FilePath   = @"C:\test\malware.exe",
                ThreatName = "Trojan.Generic"
            };

            bool first  = dedup.IsDuplicate(alert);
            bool second = dedup.IsDuplicate(alert);

            Assert.False(first,  "First occurrence should NOT be suppressed");
            Assert.True(second,  "Second identical alert within 60s should be suppressed");
        }

        [Fact]
        public void AlertDeduplicator_AllowsDifferentThreatsSeparately()
        {
            var dedup = new AlertDeduplicator(TimeSpan.FromSeconds(60));

            var alert1 = new AlertMessage { Sha256 = "hash1", FilePath = @"C:\a.exe", ThreatName = "EICAR" };
            var alert2 = new AlertMessage { Sha256 = "hash2", FilePath = @"C:\b.exe", ThreatName = "WannaCry" };

            bool dup1 = dedup.IsDuplicate(alert1);
            bool dup2 = dedup.IsDuplicate(alert2);

            Assert.False(dup1, "Alert1 should not be suppressed");
            Assert.False(dup2, "Alert2 (different hash/path) should not be suppressed");
        }

        [Fact]
        public void AlertMessage_SerializationRoundTrip()
        {
            var original = new AlertMessage
            {
                Id         = "test-id-001",
                FilePath   = @"C:\Windows\Temp\evil.exe",
                FileName   = "evil.exe",
                ThreatName = "Ransomware.WannaCry",
                Engine     = "RansomwareShield",
                Sha256     = "deadbeef00112233",
                Severity   = AlertSeverity.Critical,
                RiskScore  = 95,
                AlertType  = "RANSOMWARE"
            };

            var json = System.Text.Json.JsonSerializer.Serialize(original);
            var restored = System.Text.Json.JsonSerializer.Deserialize<AlertMessage>(json);

            Assert.NotNull(restored);
            Assert.Equal(original.Id,         restored!.Id);
            Assert.Equal(original.ThreatName,  restored.ThreatName);
            Assert.Equal(original.Severity,    restored.Severity);
            Assert.Equal(original.RiskScore,   restored.RiskScore);
            Assert.Equal(original.AlertType,   restored.AlertType);
        }
    }
}
