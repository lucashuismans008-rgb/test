using System;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;
using CyberGuard.Notifications;
using Color = System.Windows.Media.Color;
using MessageBox = System.Windows.MessageBox;

namespace CyberGuard.Desktop
{
    public partial class ThreatAlertWindow : Window
    {
        private readonly AlertMessage _alert;
        private readonly Action<AlertResponse> _onResponse;
        private DispatcherTimer? _countdownTimer;
        private int _secondsLeft = 30;
        private bool _responded;

        public ThreatAlertWindow(AlertMessage alert, Action<AlertResponse> onResponse)
        {
            InitializeComponent();
            _alert = alert;
            _onResponse = onResponse;

            PopulateUI();
            PositionBottomRight();

            if (alert.Severity <= AlertSeverity.Medium)
                StartCountdown();
        }

        // ── Populate all UI fields ──────────────────────────────────────
        private void PopulateUI()
        {
            // Title by alert type
            TxtTitle.Text = _alert.AlertType switch
            {
                "RANSOMWARE"            => "Ransomware Detected!",
                "MALWARE"               => "Malware Detected",
                "SUSPICIOUS_FILE"       => "Suspicious File Detected",
                "SUSPICIOUS_PROCESS"    => "Suspicious Process Blocked",
                "NETWORK_THREAT"        => "Network Threat Blocked",
                "USB_THREAT"            => "USB Threat Detected",
                "PROTECTION_DISABLED"   => "Protection Disabled Warning",
                _                       => "Security Threat Detected"
            };

            // Description
            TxtDescription.Text = _alert.AlertType switch
            {
                "RANSOMWARE"    => "CyberGuard has detected ransomware activity attempting to encrypt your files. Immediate action is required.",
                "MALWARE"       => "CyberGuard has detected malware that may harm your device. We recommend blocking this threat immediately.",
                "NETWORK_THREAT"=> "CyberGuard has detected and blocked suspicious network activity from your device.",
                _               => "CyberGuard has detected a suspicious file that may harm your device. We recommend blocking this file to keep your system secure."
            };

            // Threat info box
            RunThreatName.Text = _alert.ThreatName;
            TxtFileName.Text   = $"File: {_alert.FileName}";

            // Details grid
            TxtFilePath.Text  = TruncatePath(_alert.FilePath, 48);
            TxtDetection.Text = _alert.ThreatName;

            // Severity badge
            var (label, brush) = _alert.Severity switch
            {
                AlertSeverity.Critical => ("CRITICAL", new SolidColorBrush(Color.FromRgb(0xEF, 0x44, 0x44))),
                AlertSeverity.High     => ("HIGH",     new SolidColorBrush(Color.FromRgb(0xF9, 0x73, 0x16))),
                AlertSeverity.Medium   => ("MEDIUM",   new SolidColorBrush(Color.FromRgb(0xF5, 0x9E, 0x0B))),
                _                      => ("LOW",      new SolidColorBrush(Color.FromRgb(0x22, 0xC5, 0x5E)))
            };
            TxtSeverity.Text     = label;
            SeverityBadge.Background = brush;
            RiskBar.Background   = brush;

            // Risk score bar
            var ratio = Math.Clamp(_alert.RiskScore / 100.0, 0, 1);
            RiskBar.Width    = 140 * ratio;
            TxtRiskScore.Text = $"{_alert.RiskScore}/100";

            // Allow button: hide if Critical and auto-block policy
            if (_alert.Severity == AlertSeverity.Critical)
                BtnAllow.Opacity = 0.5;

            // Engine label
            TxtEngineLabel.Text = _alert.AutoQuarantined
                ? "File auto-quarantined"
                : "Total Protection";
        }

        private static string TruncatePath(string path, int max) =>
            path.Length <= max ? path : "…" + path[^(max - 1)..];

        // ── Window positioning ──────────────────────────────────────────
        private void PositionBottomRight()
        {
            var area = SystemParameters.WorkArea;
            Left = area.Right - Width - 24;
            Top  = area.Bottom - ActualHeight - 24;
        }

        protected override void OnContentRendered(EventArgs e)
        {
            base.OnContentRendered(e);
            PositionBottomRight(); // recalculate after size is known
        }

        // ── Countdown for Medium/Low alerts ────────────────────────────
        private void StartCountdown()
        {
            CountdownRow.Visibility = Visibility.Visible;
            _secondsLeft = 30;

            _countdownTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _countdownTimer.Tick += (_, _) =>
            {
                _secondsLeft--;
                TxtCountdown.Text = $"Auto-blocking in {_secondsLeft}s…";
                CountdownScale.ScaleX = _secondsLeft / 30.0;

                if (_secondsLeft <= 0)
                {
                    _countdownTimer.Stop();
                    SendResponse(AlertAction.Block);
                    Close();
                }
            };
            _countdownTimer.Start();
        }

        // ── Button handlers ─────────────────────────────────────────────
        private void BtnBlock_Click(object sender, RoutedEventArgs e)
        {
            SendResponse(AlertAction.Block);
            Close();
        }

        private void BtnAllow_Click(object sender, RoutedEventArgs e)
        {
            if (_alert.Severity >= AlertSeverity.High)
            {
                var confirm = MessageBox.Show(
                    $"Are you sure you want to allow '{_alert.FileName}'?\n\n" +
                    $"This {_alert.Severity} severity threat could cause serious damage to your system.\n\n" +
                    "Only allow this if you are certain this file is safe.",
                    "⚠️ Allow High-Severity Threat?",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning,
                    MessageBoxResult.No);

                if (confirm != MessageBoxResult.Yes) return;
            }

            SendResponse(AlertAction.Allow);
            Close();
        }

        private void BtnClose_Click(object sender, RoutedEventArgs e)
        {
            // Close = dismissed → auto-block remains in service
            SendResponse(AlertAction.Dismissed);
            Close();
        }

        private void SendResponse(AlertAction action)
        {
            if (_responded) return;
            _responded = true;
            _countdownTimer?.Stop();

            _onResponse(new AlertResponse
            {
                AlertId      = _alert.Id,
                Action       = action,
                ResponseTime = DateTime.UtcNow
            });
        }

        protected override void OnClosed(EventArgs e)
        {
            _countdownTimer?.Stop();
            base.OnClosed(e);
        }
    }
}
