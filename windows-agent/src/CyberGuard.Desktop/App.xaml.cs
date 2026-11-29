using System;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Forms;
using CyberGuard.Notifications;

namespace CyberGuard.Desktop;

/// <summary>
/// App entry point.
/// Initialises the system tray and starts the Named Pipe alert listener.
/// </summary>
public partial class App : System.Windows.Application
{
    public static SystemTrayManager TrayManager { get; } = new();
    public static AlertClient       AlertClient  { get; } = new();
    private static readonly AlertDeduplicator UiDeduplicator = new(TimeSpan.FromMinutes(15));
    private static ThreatAlertWindow? _currentActiveAlertWindow;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Keep app alive when MainWindow is hidden to tray
        ShutdownMode = ShutdownMode.OnExplicitShutdown;

        // Initialise system tray
        TrayManager.Initialize();
        TrayManager.OpenRequested  += (_, _) => ShowMainWindow();
        TrayManager.ExitRequested  += (_, _) => Shutdown();

        // Start Named Pipe listener — connects to CyberGuard Windows Service
        AlertClient.AlertReceived += OnAlertReceived;
        AlertClient.Start();

        // Show main window
        ShowMainWindow();
    }

    private void OnAlertReceived(object? sender, AlertMessage alert)
    {
        // Always marshal UI onto the dispatcher thread
        Dispatcher.Invoke(() => ShowThreatAlert(alert));
    }

    public static void ShowThreatAlert(AlertMessage alert)
    {
        // 1. Strictly deduplicate: suppress any repeated alert for this file/threat within 15 minutes
        if (UiDeduplicator.IsDuplicate(alert))
        {
            return;
        }

        // 2. Prevent popup spam: if an alert window is already open, do not stack another window
        if (_currentActiveAlertWindow != null && _currentActiveAlertWindow.IsLoaded)
        {
            TrayManager.SetStatus($"Threat Blocked: {alert.FileName}");
            return;
        }

        var window = new ThreatAlertWindow(alert, async response =>
        {
            // Send user action back to service via Named Pipe
            await AlertClient.SendResponseAsync(response);

            // Update tray tooltip
            var action = response.Action == AlertAction.Block ? "Blocked" : "Allowed";
            TrayManager.SetStatus($"{action}: {alert.FileName}");
        });

        _currentActiveAlertWindow = window;
        window.Closed += (_, _) =>
        {
            if (_currentActiveAlertWindow == window)
                _currentActiveAlertWindow = null;
        };

        window.Show();

        // Fallback balloon tip only in case popup fails to activate
        try { window.Activate(); }
        catch
        {
            TrayManager.ShowBalloon(
                "CyberGuard — Threat Detected",
                $"{alert.ThreatName} in {alert.FileName}",
                ToolTipIcon.Warning);
        }
    }

    public static void ShowMainWindow()
    {
        Current.Dispatcher.Invoke(() =>
        {
            if (Current.MainWindow is MainWindow mw)
            {
                mw.Show();
                mw.WindowState = WindowState.Normal;
                mw.Activate();
            }
            else
            {
                var main = new MainWindow();
                Current.MainWindow = main;
                main.Show();
            }
        });
    }

    protected override void OnExit(ExitEventArgs e)
    {
        AlertClient.Dispose();
        TrayManager.Dispose();
        base.OnExit(e);
    }
}
