using System;
using System.Collections.Generic;
using System.Text;
using CyberGuard.Core;

namespace CyberGuard.Detection
{
    public static class PEAnalyzer
    {
        public static double CalculateShannonEntropy(byte[] data)
        {
            if (data == null || data.Length == 0) return 0.0;
            var freq = new int[256];
            foreach (var b in data)
                freq[b]++;

            double entropy = 0.0;
            double len = data.Length;
            for (int i = 0; i < 256; i++)
            {
                if (freq[i] > 0)
                {
                    double p = freq[i] / len;
                    entropy -= p * Math.Log2(p);
                }
            }
            return entropy;
        }

        public static ThreatDetectionRecord? AnalyzePE(byte[] data, string filePath)
        {
            if (data == null || data.Length < 64) return null;

            // Check DOS Header (MZ)
            if (data[0] != 0x4D || data[1] != 0x5A) return null;

            double entropy = CalculateShannonEntropy(data);
            string ascii = Encoding.ASCII.GetString(data, 0, Math.Min(data.Length, 65536));

            var suspiciousIndicators = new List<string>();

            // Check Packing / High Entropy
            if (entropy > 7.2)
            {
                suspiciousIndicators.Add($"High Shannon Entropy ({entropy:F2} > 7.2: Packed or Encrypted payload)");
            }

            // Check Packer Signatures
            if (ascii.Contains("UPX0") || ascii.Contains("UPX1") || ascii.Contains("UPX!"))
                suspiciousIndicators.Add("UPX Packer Signature detected");
            if (ascii.Contains("VMProtect"))
                suspiciousIndicators.Add("VMProtect Virtualization Packer detected");
            if (ascii.Contains(".themida"))
                suspiciousIndicators.Add("Themida Packer Signature detected");

            // Check Suspicious Imports/Strings
            int suspiciousImportCount = 0;
            string[] suspiciousImports = {
                "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                "NtQueueApcThread", "SetWindowsHookEx", "IsDebuggerPresent",
                "CryptEncrypt", "WNetOpenEnum", "AdjustTokenPrivileges"
            };

            foreach (var imp in suspiciousImports)
            {
                if (ascii.Contains(imp))
                {
                    suspiciousImportCount++;
                }
            }

            if (suspiciousImportCount >= 3)
            {
                suspiciousIndicators.Add($"Multiple Process Injection & Evasion APIs referenced ({suspiciousImportCount} found)");
            }

            if (suspiciousIndicators.Count >= 2 || (entropy > 7.3 && suspiciousImportCount >= 1))
            {
                return new ThreatDetectionRecord
                {
                    FilePath = filePath,
                    ThreatName = "Trojan:Win32/SuspiciousPackedExecutable",
                    Severity = ThreatSeverity.High,
                    Engine = "PEAnalyzer",
                    Sha256 = MalwareSignatures.ComputeSha256(data),
                    ActionTaken = ResponseAction.Quarantine,
                    Details = string.Join("; ", suspiciousIndicators)
                };
            }

            return null;
        }
    }
}
