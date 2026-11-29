using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace CyberGuard.Core
{
    public interface IScannerEngine
    {
        Task<ThreatDetectionRecord?> ScanFileAsync(string filePath, CancellationToken ct = default);
        Task<ThreatDetectionRecord?> ScanBytesAsync(byte[] buffer, string fileName = "memory_buffer");
        Task<ScanSummary> RunScanAsync(ScanType type, string? customPath = null, IProgress<int>? progress = null, CancellationToken ct = default);
    }

    public interface IQuarantineVault
    {
        Task<QuarantineItem> QuarantineFileAsync(string filePath, string threatName, string hash);
        Task<bool> RestoreFileAsync(int id);
        Task<bool> DeletePermanentlyAsync(int id);
        Task<IReadOnlyList<QuarantineItem>> GetQuarantinedItemsAsync();
    }

    public interface IRansomwareShield
    {
        void Start();
        void Stop();
        bool IsRunning { get; }
        event EventHandler<ThreatDetectionRecord> ThreatDetected;
        IReadOnlyList<HoneypotCanaryItem> GetCanaries();
    }

    public interface IRealTimeInterceptor
    {
        void Start();
        void Stop();
        bool IsRunning { get; }
        event EventHandler<ThreatDetectionRecord> ThreatDetected;
    }

    public interface ISOCConnector
    {
        Task<bool> SendHeartbeatAsync(SecurityPosture posture);
        Task<bool> ReportThreatAsync(ThreatDetectionRecord threat);
        Task<bool> SyncQuarantineListAsync(IEnumerable<QuarantineItem> items);
    }
}
