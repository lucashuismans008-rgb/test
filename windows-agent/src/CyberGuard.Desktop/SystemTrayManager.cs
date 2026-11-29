using System;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Windows;
using System.Windows.Forms;
using Application = System.Windows.Application;

namespace CyberGuard.Desktop
{
    /// <summary>
    /// Manages the Windows system tray icon for CyberGuard.
    /// Provides context menu actions and balloon tip fallback notifications.
    /// </summary>
    public class SystemTrayManager : IDisposable
    {
        private NotifyIcon _notifyIcon = null!;
        private bool _disposed;

        public event EventHandler? OpenRequested;
        public event EventHandler? ScanRequested;
        public event EventHandler? ExitRequested;

        public void Initialize()
        {
            _notifyIcon = new NotifyIcon
            {
                Icon    = LoadIcon(),
                Visible = true,
                Text    = "CyberGuard Total Protection — Active"
            };

            var menu = new ContextMenuStrip();

            var openItem = new ToolStripMenuItem("🛡  Open CyberGuard");
            openItem.Font = new Font(openItem.Font, openItem.Font.Style | System.Drawing.FontStyle.Bold);
            openItem.Click += (_, _) => OpenRequested?.Invoke(this, EventArgs.Empty);

            var scanItem  = new ToolStripMenuItem("⚡  Scan Now");
            scanItem.Click += (_, _) => ScanRequested?.Invoke(this, EventArgs.Empty);

            var sepItem   = new ToolStripSeparator();

            var exitItem  = new ToolStripMenuItem("✕  Exit CyberGuard");
            exitItem.Click += (_, _) =>
            {
                ExitRequested?.Invoke(this, EventArgs.Empty);
                Application.Current?.Dispatcher.Invoke(() => Application.Current.Shutdown());
            };

            menu.Items.AddRange(new ToolStripItem[] { openItem, scanItem, sepItem, exitItem });
            _notifyIcon.ContextMenuStrip = menu;

            _notifyIcon.DoubleClick += (_, _) => OpenRequested?.Invoke(this, EventArgs.Empty);
        }

        /// <summary>
        /// Show a balloon-tip fallback notification (when popup window is not available).
        /// </summary>
        public void ShowBalloon(string title, string text, ToolTipIcon icon = ToolTipIcon.Warning)
        {
            _notifyIcon.BalloonTipTitle = title;
            _notifyIcon.BalloonTipText  = text;
            _notifyIcon.BalloonTipIcon  = icon;
            _notifyIcon.ShowBalloonTip(5000);
        }

        /// <summary>
        /// Update the tray icon tooltip status text.
        /// </summary>
        public void SetStatus(string status)
        {
            var text = $"CyberGuard Total Protection — {status}";
            // NotifyIcon.Text is limited to 128 chars
            _notifyIcon.Text = text.Length > 127 ? text[..127] : text;
        }

        private static Icon LoadIcon()
        {
            // Try loading a custom embedded shield icon; fall back to system shield icon
            try
            {
                var assembly = Assembly.GetExecutingAssembly();
                var resourceName = "CyberGuard.Desktop.Resources.shield.ico";
                using var stream = assembly.GetManifestResourceStream(resourceName);
                if (stream != null)
                    return new Icon(stream);
            }
            catch { /* ignore */ }

            // Fallback: use a system-provided security-related icon
            return SystemIcons.Shield;
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            _notifyIcon.Visible = false;
            _notifyIcon.Dispose();
        }
    }
}
