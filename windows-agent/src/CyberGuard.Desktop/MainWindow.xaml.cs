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

            _realtime.ThreatDetected += OnThreatDetected;
            _ransomware.ThreatDetected += OnThreatDetected;

            _realtime.Start();
            _ransomware.Start();

            LoadQuarantineAsync();
        }

        private void OnThreatDetected(object? sender, ThreatDetectionRecord threat)
        {
            Dispatcher.Invoke(() =>
            {
                _posture.ActiveThreatsCount++;
                TxtThreatCount.Text = _posture.ActiveThreatsCount.ToString();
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
                // Reset nav button backgrounds
                BtnNavOverview.Background = Brushes.Transparent;
                BtnNavScanner.Background = Brushes.Transparent;
                BtnNavRealtime.Background = Brushes.Transparent;
                BtnNavRansomware.Background = Brushes.Transparent;
                BtnNavQuarantine.Background = Brushes.Transparent;
                BtnNavThreats.Background = Brushes.Transparent;
                BtnNavSoc.Background = Brushes.Transparent;

                btn.Background = new SolidColorBrush(Color.FromRgb(37, 99, 235));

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
            TxtScanDetails.Text = "Scanning endpoint storage...";

            var progress = new Progress<int>(pct =>
            {
                ProgScan.Value = pct;
                TxtScanDetails.Text = $"Progress: {pct}%";
            });

            try
            {
                var summary = await _scanner.RunScanAsync(type, customPath, progress, _scanCts.Token);
                ProgScan.Value = 100;
                TxtScanStatus.Text = $"Scan Finished ({summary.Status})";
                TxtScanDetails.Text = $"Files scanned: {summary.FilesScanned} | Threats detected: {summary.ThreatsDetected} | Time: {summary.DurationSeconds:F2}s";
                TxtLastScan.Text = $"Last scan: {DateTime.Now:g} ({type})";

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
    }
}
