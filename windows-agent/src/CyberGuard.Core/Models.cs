using System;
using System.Collections.Generic;

namespace CyberGuard.Core
{
    public enum ThreatSeverity
    {
        Informational,
        Low,
        Medium,
        High,
        Critical
    }

    public enum ScanType
    {
        Quick,
        Full,
        Custom
    }

    public enum ResponseAction
    {
        None,
        Alert,
        Block,
        Quarantine,
        TerminateProcess,
        IsolateHost
    }

    public class ThreatDetectionRecord
    {
        public string Id { get; set; } = Guid.NewGuid().ToString();
        public string FilePath { get; set; } = string.Empty;
        public string ThreatName { get; set; } = string.Empty;
        public string Engine { get; set; } = "CyberGuard-AV";
        public ThreatSeverity Severity { get; set; } = ThreatSeverity.High;
        public string Sha256 { get; set; } = string.Empty;
        public ResponseAction ActionTaken { get; set; } = ResponseAction.Quarantine;
        public DateTime Timestamp { get; set; } = DateTime.UtcNow;
        public string Details { get; set; } = string.Empty;
    }

    public class ScanSummary
    {
        public string ScanId { get; set; } = Guid.NewGuid().ToString("N");
        public ScanType Type { get; set; } = ScanType.Quick;
        public string Status { get; set; } = "Completed";
        public int FilesScanned { get; set; }
        public int ThreatsDetected { get; set; }
        public double DurationSeconds { get; set; }
        public DateTime StartTime { get; set; } = DateTime.UtcNow;
        public DateTime? EndTime { get; set; }
        public List<ThreatDetectionRecord> Findings { get; set; } = new();
    }

    public class QuarantineItem
    {
        public int Id { get; set; }
        public string OriginalPath { get; set; } = string.Empty;
        public string VaultFileName { get; set; } = string.Empty;
        public string ThreatName { get; set; } = string.Empty;
        public string Sha256 { get; set; } = string.Empty;
        public long OriginalSize { get; set; }
        public DateTime QuarantinedAt { get; set; } = DateTime.UtcNow;
        public string Status { get; set; } = "Quarantined";
    }

    public class SecurityPosture
    {
        public string EngineVersion { get; set; } = "2.4.0";
        public string DefinitionsVersion { get; set; } = "2026.11.28.01";
        public int DefinitionsCount { get; set; } = 48500;
        public bool RealTimeProtection { get; set; } = true;
        public bool RansomwareShield { get; set; } = true;
        public bool CloudReputation { get; set; } = true;
        public bool BehavioralAnalysis { get; set; } = true;
        public bool TamperProtection { get; set; } = true;
        public bool CooperativeDefenderMode { get; set; } = true;
        public DateTime? LastScanTime { get; set; }
        public int ActiveThreatsCount { get; set; }
        public int QuarantinedCount { get; set; }
        public string EngineStatus { get; set; } = "ACTIVE";
    }

    public class HoneypotCanaryItem
    {
        public string Path { get; set; } = string.Empty;
        public string ExpectedSha256 { get; set; } = string.Empty;
        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
        public bool IsTampered { get; set; }
    }
}
