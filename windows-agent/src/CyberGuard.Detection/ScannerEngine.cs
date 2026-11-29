using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using CyberGuard.Core;
using CyberGuard.ThreatIntelligence;

namespace CyberGuard.Detection
{
    public class ScannerEngine : IScannerEngine
    {
        private readonly VirusTotalClient _vtClient;

        public ScannerEngine(string? virusTotalApiKey = null)
        {
            _vtClient = new VirusTotalClient(virusTotalApiKey);
        }

        public async Task<ThreatDetectionRecord?> ScanBytesAsync(byte[] buffer, string fileName = "memory_buffer")
        {
            if (buffer == null || buffer.Length == 0) return null;

            // 1. Signature Check (EICAR & Known Hashes)
            var sigMatch = MalwareSignatures.CheckSignatures(buffer, fileName);
            if (sigMatch != null) return sigMatch;

            // 2. PE Structure & Entropy Check
            var peMatch = PEAnalyzer.AnalyzePE(buffer, fileName);
            if (peMatch != null) return peMatch;

            // 3. Heuristic Script Check
            var heuMatch = HeuristicScanner.ScanHeuristics(buffer, fileName);
            if (heuMatch != null) return heuMatch;

            // 4. VirusTotal v3 Cloud API Reputation Check
            var vtMatch = await _vtClient.ScanFileWithVirusTotalAsync(fileName, buffer);
            if (vtMatch != null) return vtMatch;

            return null;
        }

        public async Task<ThreatDetectionRecord?> ScanFileAsync(string filePath, CancellationToken ct = default)
        {
            if (!File.Exists(filePath)) return null;

            byte[] data;
            try
            {
                // Read up to 20MB for fast scanning
                using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                long bytesToRead = Math.Min(fs.Length, 20 * 1024 * 1024);
                data = new byte[bytesToRead];
                await fs.ReadAsync(data.AsMemory(0, (int)bytesToRead), ct);
            }
            catch (UnauthorizedAccessException)
            {
                // Windows Defender or OS Minifilter may have intercepted and locked the malicious file
                return new ThreatDetectionRecord
                {
                    FilePath = filePath,
                    ThreatName = "CooperativeDefender:AccessLockedThreat",
                    Severity = ThreatSeverity.High,
                    Engine = "DefenderCooperation",
                    ActionTaken = ResponseAction.Block,
                    Details = "File is locked by OS/Windows Defender kernel filter; file access blocked."
                };
            }
            catch (IOException ex) when (ex.HResult == -2147024864 || ex.Message.Contains("virus") || ex.Message.Contains("operation did not complete"))
            {
                // Operation did not complete because the file contains a virus or potentially unwanted software (HRESULT 0x800700E1)
                return new ThreatDetectionRecord
                {
                    FilePath = filePath,
                    ThreatName = "WindowsDefender:ThreatBlocked",
                    Severity = ThreatSeverity.Critical,
                    Engine = "DefenderCooperation",
                    ActionTaken = ResponseAction.Quarantine,
                    Details = "Interception confirmed: Windows Defender actively quarantined or blocked this file on disk."
                };
            }
            catch
            {
                // File in exclusive use by another system process
                return null;
            }

            // Local checks
            var localMatch = await ScanBytesAsync(data, filePath);
            if (localMatch != null) return localMatch;

            // VirusTotal cloud scan on full file hash if file is larger than 20MB
            if (new FileInfo(filePath).Length > 20 * 1024 * 1024)
            {
                var vtLargeMatch = await _vtClient.ScanFileWithVirusTotalAsync(filePath, null, ct);
                if (vtLargeMatch != null) return vtLargeMatch;
            }

            return null;
        }

        public async Task<ScanSummary> RunScanAsync(
            ScanType type,
            string? customPath = null,
            IProgress<int>? progress = null,
            CancellationToken ct = default)
        {
            var sw = Stopwatch.StartNew();
            var summary = new ScanSummary
            {
                Type = type,
                StartTime = DateTime.UtcNow
            };

            var targetDirectories = new List<string>();

            switch (type)
            {
                case ScanType.Quick:
                    targetDirectories.Add(Path.GetTempPath());
                    string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                    targetDirectories.Add(Path.Combine(userProfile, "Downloads"));
                    targetDirectories.Add(Environment.GetFolderPath(Environment.SpecialFolder.Startup));
                    break;

                case ScanType.Full:
                    string systemDrive = Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\";
                    targetDirectories.Add(Path.Combine(systemDrive, "Users"));
                    targetDirectories.Add(Path.Combine(systemDrive, "ProgramData"));
                    targetDirectories.Add(Path.GetTempPath());
                    break;

                case ScanType.Custom:
                    if (!string.IsNullOrEmpty(customPath) && Directory.Exists(customPath))
                    {
                        targetDirectories.Add(customPath);
                    }
                    else if (!string.IsNullOrEmpty(customPath) && File.Exists(customPath))
                    {
                        var singleThreat = await ScanFileAsync(customPath, ct);
                        summary.FilesScanned = 1;
                        if (singleThreat != null)
                        {
                            summary.ThreatsDetected = 1;
                            summary.Findings.Add(singleThreat);
                        }
                        sw.Stop();
                        summary.DurationSeconds = sw.Elapsed.TotalSeconds;
                        summary.EndTime = DateTime.UtcNow;
                        return summary;
                    }
                    break;
            }

            var filesToScan = new List<string>();
            foreach (var dir in targetDirectories)
            {
                if (Directory.Exists(dir))
                {
                    try
                    {
                        var files = Directory.GetFiles(dir, "*.*", SearchOption.TopDirectoryOnly);
                        filesToScan.AddRange(files);
                    }
                    catch { }
                }
            }

            int total = filesToScan.Count;
            int count = 0;

            foreach (var file in filesToScan)
            {
                if (ct.IsCancellationRequested)
                {
                    summary.Status = "Aborted";
                    break;
                }

                try
                {
                    var threat = await ScanFileAsync(file, ct);
                    if (threat != null)
                    {
                        summary.Findings.Add(threat);
                        summary.ThreatsDetected++;
                    }
                }
                catch { }

                count++;
                summary.FilesScanned = count;
                if (total > 0 && progress != null)
                {
                    progress.Report((int)((count / (double)total) * 100));
                }
            }

            sw.Stop();
            summary.DurationSeconds = sw.Elapsed.TotalSeconds;
            summary.EndTime = DateTime.UtcNow;
            return summary;
        }
    }
}
