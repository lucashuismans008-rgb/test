using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using CyberGuard.Core;

namespace CyberGuard.Detection
{
    public static class HeuristicScanner
    {
        private static readonly string[] ScriptExtensions = { ".ps1", ".bat", ".cmd", ".vbs", ".js", ".wsf", ".hta" };

        public static ThreatDetectionRecord? ScanHeuristics(byte[] data, string filePath)
        {
            if (data == null || data.Length == 0) return null;

            string ext = Path.GetExtension(filePath).ToLowerInvariant();
            string text = Encoding.UTF8.GetString(data);

            var suspiciousRules = new List<string>();

            // 1. PowerShell Download Cradle / AMSI Bypass
            if (Regex.IsMatch(text, @"\[Ref\]\.Assembly\.GetType\(.*AmsiUtils.*\)", RegexOptions.IgnoreCase))
            {
                suspiciousRules.Add("Memory AMSI Bypass attempt detected");
            }

            if (Regex.IsMatch(text, @"(DownloadString|DownloadFile)\s*\(\s*['""]http", RegexOptions.IgnoreCase))
            {
                suspiciousRules.Add("Remote script download cradle (WebClient/Net.HttpClient)");
            }

            if (Regex.IsMatch(text, @"Invoke-Expression|IEX\b", RegexOptions.IgnoreCase) &&
                Regex.IsMatch(text, @"FromBase64String|\[System\.Convert\]", RegexOptions.IgnoreCase))
            {
                suspiciousRules.Add("Base64 Encoded In-Memory Script Execution (IEX cradle)");
            }

            // 2. Suspicious Process Masquerading / Shadow Copy Tampering
            if (Regex.IsMatch(text, @"vssadmin\s+delete\s+shadows", RegexOptions.IgnoreCase) ||
                Regex.IsMatch(text, @"wmic\s+shadowcopy\s+delete", RegexOptions.IgnoreCase) ||
                Regex.IsMatch(text, @"bcdedit\s+/set\s+.*recoveryenabled\s+No", RegexOptions.IgnoreCase))
            {
                suspiciousRules.Add("Ransomware Shadow Copy / Recovery Tampering Command");
            }

            // 3. VBScript / Batch Obfuscation
            if (ext == ".vbs" || ext == ".js")
            {
                if (Regex.IsMatch(text, @"WScript\.Shell.*\.Run\(.*(powershell|cmd)\.exe", RegexOptions.IgnoreCase))
                {
                    suspiciousRules.Add("Script Spawning Interactive Command Shell");
                }
            }

            if (suspiciousRules.Count > 0)
            {
                ThreatSeverity severity = suspiciousRules.Exists(r => r.Contains("Ransomware") || r.Contains("AMSI Bypass"))
                    ? ThreatSeverity.Critical
                    : ThreatSeverity.High;

                return new ThreatDetectionRecord
                {
                    FilePath = filePath,
                    ThreatName = "Heuristic:Script/SuspiciousPayload",
                    Severity = severity,
                    Engine = "HeuristicEngine",
                    Sha256 = MalwareSignatures.ComputeSha256(data),
                    ActionTaken = ResponseAction.Quarantine,
                    Details = string.Join("; ", suspiciousRules)
                };
            }

            return null;
        }
    }
}
