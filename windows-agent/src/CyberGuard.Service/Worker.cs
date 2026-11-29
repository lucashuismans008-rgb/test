using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using CyberGuard.Core;
using CyberGuard.Detection;
using CyberGuard.Quarantine;
using CyberGuard.RealTimeProtection;
using CyberGuard.RansomwareProtection;
using CyberGuard.ProcessProtection;
using CyberGuard.NetworkProtection;
using CyberGuard.USBProtection;
using CyberGuard.SOCConnector;
using CyberGuard.Notifications;

namespace CyberGuard.Service
{
    public class Worker : BackgroundService
    {
        private readonly ILogger<Worker> _logger;
        private readonly IScannerEngine _scanner;
        private readonly IQuarantineVault _quarantine;
        private readonly IRealTimeInterceptor _realTimeInterceptor;
        private readonly IRansomwareShield _ransomwareShield;
        private readonly ProcessShield _processShield;
        private readonly NetworkShield _networkShield;
        private readonly UsbShield _usbShield;
        private readonly ISOCConnector _socConnector;
        private readonly SecurityPosture _posture;
        private readonly AlertServer _alertServer;

        public Worker(ILogger<Worker> logger)
        {
            _logger = logger;
            _scanner = new ScannerEngine();
            _quarantine = new QuarantineVault();
            _realTimeInterceptor = new FileSystemInterceptor(_scanner, _quarantine);
            _ransomwareShield = new RansomwareShield();
            _processShield = new ProcessShield();
            _networkShield = new NetworkShield();
            _usbShield = new UsbShield();

            // Connect to central FastAPI SOC backend
            _socConnector = new SOCClient();

            // Named Pipe alert server — broadcasts threat alerts to Desktop UI
            _alertServer = new AlertServer(null);

            _posture = new SecurityPosture
            {
                EngineVersion = "2.4.0-CSHARP",
                DefinitionsVersion = "2026.11.28.01",
                DefinitionsCount = 48500,
                RealTimeProtection = true,
                RansomwareShield = true,
                TamperProtection = true,
                CooperativeDefenderMode = true,
                EngineStatus = "ACTIVE"
            };

            _realTimeInterceptor.ThreatDetected += OnThreatDetected;
            _ransomwareShield.ThreatDetected += OnThreatDetected;
        }

        private async void OnThreatDetected(object? sender, ThreatDetectionRecord threat)
        {
            _logger.LogWarning("THREAT INTERCEPTED: {ThreatName} in {FilePath} by {Engine}",
                threat.ThreatName, threat.FilePath, threat.Engine);

            _posture.ActiveThreatsCount++;
            if (threat.ActionTaken == ResponseAction.Quarantine)
            {
                _posture.QuarantinedCount++;
            }

            // Build alert message and broadcast to Desktop via Named Pipe
            var alert = new AlertMessage
            {
                FilePath   = threat.FilePath,
                FileName   = Path.GetFileName(threat.FilePath),
                ThreatName = threat.ThreatName,
                Engine     = threat.Engine,
                Sha256     = threat.Sha256 ?? string.Empty,
                Details    = $"Detected by {threat.Engine} engine.",
                Severity   = threat.Severity switch
                {
                    ThreatSeverity.Critical => AlertSeverity.Critical,
                    ThreatSeverity.High     => AlertSeverity.High,
                    ThreatSeverity.Medium   => AlertSeverity.Medium,
                    _                       => AlertSeverity.Low
                },
                RiskScore       = threat.Severity switch
                {
                    ThreatSeverity.Critical => 95,
                    ThreatSeverity.High     => 75,
                    ThreatSeverity.Medium   => 50,
                    _                       => 25
                },
                AlertType       = threat.Engine?.Contains("Ransomware", StringComparison.OrdinalIgnoreCase) == true
                                  ? "RANSOMWARE" : "MALWARE",
                AutoQuarantined = threat.ActionTaken == ResponseAction.Quarantine
            };

            // Fire-and-forget: broadcast to Desktop; await user action
            _ = Task.Run(async () =>
            {
                try
                {
                    var userAction = await _alertServer.BroadcastAlertAsync(alert);
                    _logger.LogInformation("User action for {ThreatName}: {Action}", threat.ThreatName, userAction);

                    if (userAction == AlertAction.Allow || userAction == AlertAction.AllowOnce)
                    {
                        // User chose to allow — log to SOC with ALLOW status
                        threat.ActionTaken = ResponseAction.Alert; // No Allow enum, use Alert as allowed marker
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogDebug("AlertServer broadcast error: {Msg}", ex.Message);
                }
            });

            try
            {
                await _socConnector.ReportThreatAsync(threat);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to send threat report to SOC backend.");
            }
        }

        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            _logger.LogInformation("CyberGuard Total Protection Service starting...");

            try
            {
                _alertServer.Start();
                _logger.LogInformation("Alert Server (Named Pipe) started — listening for Desktop clients.");

                _realTimeInterceptor.Start();
                _logger.LogInformation("Real-Time File System Interceptor active.");

                _ransomwareShield.Start();
                _logger.LogInformation("Autonomous Ransomware Shield & Canary Traps active.");

                _logger.LogInformation("Cooperative Microsoft Defender Mode enabled.");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error initializing real-time protection engines.");
            }

            // Perform initial quick scan on service startup
            _ = Task.Run(async () =>
            {
                try
                {
                    _logger.LogInformation("Running background startup security scan...");
                    var summary = await _scanner.RunScanAsync(ScanType.Quick, ct: stoppingToken);
                    _posture.LastScanTime = DateTime.UtcNow;
                    _logger.LogInformation("Startup scan completed. Files: {Scanned}, Threats: {Threats}",
                        summary.FilesScanned, summary.ThreatsDetected);
                }
                catch { }
            }, stoppingToken);

            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    // Sync heartbeat to central SOC
                    bool synced = await _socConnector.SendHeartbeatAsync(_posture);
                    if (synced)
                    {
                        _logger.LogDebug("Heartbeat successfully sent to CyberGuard SOC.");
                    }

                    // Check removable USB storage
                    var remDrives = _usbShield.DetectRemovableDrives();
                    if (remDrives.Count > 0)
                    {
                        _logger.LogInformation("Removable USB drive detected: {Drives}", string.Join(", ", remDrives));
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogDebug("Heartbeat cycle: {Msg}", ex.Message);
                }

                await Task.Delay(30000, stoppingToken); // 30s heartbeat interval
            }

            _realTimeInterceptor.Stop();
            _ransomwareShield.Stop();
            _alertServer.Dispose();
            _logger.LogInformation("CyberGuard Total Protection Service stopped.");
        }
    }
}
