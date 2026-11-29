using System;
using System.Collections.ObjectModel;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;
using CyberGuard.Core;
using CyberGuard.Detection;
using CyberGuard.Quarantine;
using CyberGuard.RealTimeProtection;
using CyberGuard.RansomwareProtection;
using CyberGuard.SOCConnector;
using Button = System.Windows.Controls.Button;
using Brushes = System.Windows.Media.Brushes;
using Brush = System.Windows.Media.Brush;
using Color = System.Windows.Media.Color;
using OpenFileDialog = Microsoft.Win32.OpenFileDialog;
using MessageBox = System.Windows.MessageBox;

namespace CyberGuard.Desktop
{
    public partial class MainWindow : Window
    {
        private readonly IScannerEngine _scanner;
        private readonly IQuarantineVault _quarantine;
        private readonly IRealTimeInterceptor _realtime;
        private readonly IRansomwareShield _ransomware;
        private readonly ISOCConnector _soc;
        private readonly SecurityPosture _posture;
        private readonly ObservableCollection<string> _threatLog = new();
        private CancellationTokenSource? _scanCts;

        public MainWindow()
        {
            InitializeComponent();

            _scanner = new ScannerEngine();
            _quarantine = new QuarantineVault();
            _realtime = new FileSystemInterceptor(_scanner, _quarantine);
            _ransomware = new RansomwareShield();
            _soc = new SOCClient();

            _posture = new SecurityPosture();

            ListThreats.ItemsSource = _threatLog;

            _realtime.ThreatDetected   += OnThreatDetected;
            _realtime.ThreatDetected   += OnThreatDetectedWithPopup;
            _ransomware.ThreatDetected += OnThreatDetected;
            _ransomware.ThreatDetected += OnThreatDetectedWithPopup;

            _realtime.Start();
            _ransomware.Start();

            ChkRealTime.Checked += (_, _) => UpdateProtectionStatus();
            ChkRealTime.Unchecked += (_, _) => UpdateProtectionStatus();
            ChkRansomShield.Checked += (_, _) => UpdateProtectionStatus();
            ChkRansomShield.Unchecked += (_, _) => UpdateProtectionStatus();
            ChkCooperativeDefender.Checked += (_, _) => UpdateProtectionStatus();
            ChkCooperativeDefender.Unchecked += (_, _) => UpdateProtectionStatus();

            LoadQuarantineAsync();
        }

        private void UpdateProtectionStatus()
        {
            if (ChkRealTime.IsChecked != true || ChkRansomShield.IsChecked != true)
            {
                TxtHeroStatus.Text = "PARTIALLY PROTECTED";
                if (TryFindResource("BrushWarningAmber") is Brush warnBrush)
                    TxtHeroStatus.Foreground = warnBrush;
                TxtHeroSubtext.Text = "One or more real-time protection shields are currently disabled.";
            }
            else if (_posture.ActiveThreatsCount > 0)
            {
                TxtHeroStatus.Text = "ATTENTION REQUIRED";
                if (TryFindResource("BrushDangerRed") is Brush dangerBrush)
                    TxtHeroStatus.Foreground = dangerBrush;
            }
            else
            {
                TxtHeroStatus.Text = "PROTECTED";
                if (TryFindResource("BrushCyberPurple") is Brush purpleBrush)
                    TxtHeroStatus.Foreground = purpleBrush;
                TxtHeroSubtext.Text = "AI Engine & Behavioral Shields are actively protecting your system.";
            }
        }

        private void OnThreatDetected(object? sender, ThreatDetectionRecord threat)
        {
            Dispatcher.Invoke(() =>
            {
                _posture.ActiveThreatsCount++;
                TxtThreatCount.Text = _posture.ActiveThreatsCount.ToString();
                TxtHeroStatus.Text = "ATTENTION REQUIRED";
                if (TryFindResource("BrushDangerRed") is Brush dangerBrush)
                    TxtHeroStatus.Foreground = dangerBrush;
                TxtHeroSubtext.Text = $"Threat intercepted: {threat.ThreatName} ({threat.Severity}). Quarantined to vault.";
                _threatLog.Insert(0, $"[{DateTime.Now:HH:mm:ss}] ⚠️ {threat.ThreatName} intercepted in {threat.FilePath} ({threat.Severity})");
                LoadQuarantineAsync();
            });
        }

        private async void LoadQuarantineAsync()
        {
            try
            {
                var items = await _quarantine.GetQuarantinedItemsAsync();
                GridQuarantine.ItemsSource = items;
                TxtQuarantineCount.Text = items.Count.ToString();
            }
            catch { }
        }

        private void Nav_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Button btn && btn.Tag is string tag)
            {
                var activeStyle = (Style)FindResource("NavButtonActiveStyle");
                var inactiveStyle = (Style)FindResource("NavButtonStyle");

                BtnNavOverview.Style = inactiveStyle;
                BtnNavScanner.Style = inactiveStyle;
                BtnNavRealtime.Style = inactiveStyle;
                BtnNavRansomware.Style = inactiveStyle;
                BtnNavQuarantine.Style = inactiveStyle;
                BtnNavThreats.Style = inactiveStyle;
                BtnNavSoc.Style = inactiveStyle;

                btn.Style = activeStyle;

                PanelOverview.Visibility = Visibility.Collapsed;
                PanelScanner.Visibility = Visibility.Collapsed;
                PanelRealTime.Visibility = Visibility.Collapsed;
                PanelQuarantine.Visibility = Visibility.Collapsed;
                PanelThreats.Visibility = Visibility.Collapsed;
                PanelSOC.Visibility = Visibility.Collapsed;

                switch (tag)
                {
                    case "Overview":
                        PanelOverview.Visibility = Visibility.Visible;
                        break;
                    case "Scanner":
                        PanelScanner.Visibility = Visibility.Visible;
                        break;
                    case "RealTime":
                    case "Ransomware":
                        PanelRealTime.Visibility = Visibility.Visible;
                        break;
                    case "Quarantine":
                        PanelQuarantine.Visibility = Visibility.Visible;
                        LoadQuarantineAsync();
                        break;
                    case "Threats":
                        PanelThreats.Visibility = Visibility.Visible;
                        break;
                    case "SOC":
                        PanelSOC.Visibility = Visibility.Visible;
                        break;
                }
            }
        }

        private void BtnToggleTheme_Click(object sender, RoutedEventArgs e)
        {
            CyberGuard.Desktop.Themes.ThemeManager.ToggleTheme();
            bool isDark = CyberGuard.Desktop.Themes.ThemeManager.CurrentTheme == CyberGuard.Desktop.Themes.AppTheme.Dark;
            TxtThemeIcon.Text = isDark ? "☀️" : "🌙";
            TxtThemeLabel.Text = isDark ? "Light Theme" : "Dark Theme";
        }

        private async void BtnQuickScan_Click(object sender, RoutedEventArgs e)
        {
            await RunScanAsync(ScanType.Quick);
        }

        private async void BtnFullScan_Click(object sender, RoutedEventArgs e)
        {
            await RunScanAsync(ScanType.Full);
        }

        private async void BtnCustomScan_Click(object sender, RoutedEventArgs e)
        {
            var dialog = new OpenFileDialog
            {
                Title = "Select File or Executable to Scan",
                Filter = "All Files (*.*)|*.*|Executables (*.exe;*.dll)|*.exe;*.dll"
            };

            if (dialog.ShowDialog() == true)
            {
                await RunScanAsync(ScanType.Custom, dialog.FileName);
            }
        }

        private async Task RunScanAsync(ScanType type, string? customPath = null)
        {
            Nav_Click(BtnNavScanner, new RoutedEventArgs());
            _scanCts?.Cancel();
            _scanCts = new CancellationTokenSource();

            TxtScanStatus.Text = $"Running {type} Scan...";
            ProgScan.Value = 0;
            TxtScanPct.Text = "0%";
            TxtScanDetails.Text = "Scanning endpoint storage...";

            var progress = new Progress<int>(pct =>
            {
                ProgScan.Value = pct;
                TxtScanPct.Text = $"{pct}%";
                TxtScanDetails.Text = $"Scanning system files... ({pct}%)";
            });

            try
            {
                var summary = await _scanner.RunScanAsync(type, customPath, progress, _scanCts.Token);
                ProgScan.Value = 100;
                TxtScanPct.Text = "100%";
                TxtScanStatus.Text = $"Scan Completed ({summary.Status})";
                TxtScanDetails.Text = $"Files scanned: {summary.FilesScanned:N0} | Threats detected: {summary.ThreatsDetected} | Elapsed: {summary.DurationSeconds:F1}s";
                TxtLastScan.Text = $"Last Scan: Today, {DateTime.Now:hh:mm tt}";

                foreach (var threat in summary.Findings)
                {
                    _threatLog.Insert(0, $"[{DateTime.Now:HH:mm:ss}] 🚨 {threat.ThreatName} found in {threat.FilePath}");
                    try { await _quarantine.QuarantineFileAsync(threat.FilePath, threat.ThreatName, threat.Sha256); } catch { }
                }

                LoadQuarantineAsync();
            }
            catch (Exception ex)
            {
                TxtScanStatus.Text = "Scan Error";
                TxtScanDetails.Text = ex.Message;
            }
        }

        private void BtnRefreshQuarantine_Click(object sender, RoutedEventArgs e)
        {
            LoadQuarantineAsync();
        }

        private async void BtnTestHeartbeat_Click(object sender, RoutedEventArgs e)
        {
            bool ok = await _soc.SendHeartbeatAsync(_posture);
            MessageBox.Show(ok ? "Heartbeat confirmed by SOC Server!" : "Failed to reach SOC Server (Telemetry buffered offline).",
                "SOC Telemetry Sync", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
        }

        // ── Minimize to tray instead of closing ────────────────────────
        protected override void OnClosing(System.ComponentModel.CancelEventArgs e)
        {
            e.Cancel = true;  // Don't actually close
            Hide();           // Hide window; tray icon keeps app alive
            App.TrayManager.ShowBalloon(
                "CyberGuard is still running",
                "CyberGuard Total Protection is active in the background.\nRight-click the tray icon to open or exit.",
                System.Windows.Forms.ToolTipIcon.Info);
        }

        // ── Wire real-time detections → notification popups ────────────
        private void OnThreatDetectedWithPopup(object? sender, ThreatDetectionRecord threat)
        {
            Dispatcher.Invoke(() =>
            {
                _posture.ActiveThreatsCount++;
                TxtThreatCount.Text = _posture.ActiveThreatsCount.ToString();
                _threatLog.Insert(0,
                    $"[{DateTime.Now:HH:mm:ss}] ⚠️ {threat.ThreatName} in {System.IO.Path.GetFileName(threat.FilePath)} ({threat.Severity})");
                LoadQuarantineAsync();

                // Show interactive popup
                var alert = new CyberGuard.Notifications.AlertMessage
                {
                    FilePath   = threat.FilePath,
                    FileName   = System.IO.Path.GetFileName(threat.FilePath),
                    ThreatName = threat.ThreatName,
                    Engine     = threat.Engine,
                    Sha256     = threat.Sha256 ?? string.Empty,
                    Severity   = threat.Severity switch
                    {
                        ThreatSeverity.Critical => CyberGuard.Notifications.AlertSeverity.Critical,
                        ThreatSeverity.High     => CyberGuard.Notifications.AlertSeverity.High,
                        ThreatSeverity.Medium   => CyberGuard.Notifications.AlertSeverity.Medium,
                        _                       => CyberGuard.Notifications.AlertSeverity.Low
                    },
                    RiskScore      = threat.Severity switch
                    {
                        ThreatSeverity.Critical => 95,
                        ThreatSeverity.High     => 75,
                        ThreatSeverity.Medium   => 50,
                        _                       => 25
                    },
                    AlertType      = threat.Engine?.Contains("Ransomware", StringComparison.OrdinalIgnoreCase) == true
                                     ? "RANSOMWARE" : "MALWARE",
                    AutoQuarantined = threat.ActionTaken == ResponseAction.Quarantine
                };

                App.ShowThreatAlert(alert);
            });
        }
    }
}
