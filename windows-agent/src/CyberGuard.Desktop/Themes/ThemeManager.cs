using System;
using System.Windows;
using System.Windows.Media;
using Color = System.Windows.Media.Color;
using Application = System.Windows.Application;

namespace CyberGuard.Desktop.Themes
{
    public enum AppTheme
    {
        Light,
        Dark
    }

    public static class ThemeManager
    {
        public static AppTheme CurrentTheme { get; private set; } = AppTheme.Light;
        public static event EventHandler<AppTheme>? ThemeChanged;

        public static void SetTheme(AppTheme theme)
        {
            CurrentTheme = theme;
            var res = Application.Current.Resources;

            if (theme == AppTheme.Light)
            {
                res["BrushWindowBackground"]    = new SolidColorBrush(Color.FromRgb(0xF8, 0xF9, 0xFC));
                res["BrushSidebarBackground"]   = new SolidColorBrush(Color.FromRgb(0xFF, 0xFF, 0xFF));
                res["BrushSidebarBorder"]       = new SolidColorBrush(Color.FromRgb(0xE8, 0xE7, 0xF0));
                res["BrushCardBackground"]      = new SolidColorBrush(Color.FromRgb(0xFF, 0xFF, 0xFF));
                res["BrushCardBorder"]          = new SolidColorBrush(Color.FromRgb(0xE8, 0xE7, 0xF0));
                res["BrushCardInnerBackground"] = new SolidColorBrush(Color.FromRgb(0xF8, 0xF9, 0xFC));
                res["BrushTextPrimary"]         = new SolidColorBrush(Color.FromRgb(0x10, 0x15, 0x2B));
                res["BrushTextSecondary"]       = new SolidColorBrush(Color.FromRgb(0x77, 0x78, 0x8A));
                res["BrushTextMuted"]           = new SolidColorBrush(Color.FromRgb(0x9E, 0x9E, 0xB2));
                res["BrushSoftLavender"]        = new SolidColorBrush(Color.FromRgb(0xF3, 0xEF, 0xFF));
                res["BrushLavenderBadge"]       = new SolidColorBrush(Color.FromRgb(0xEE, 0xE9, 0xFD));
                res["BrushNavInactive"]         = new SolidColorBrush(Color.FromRgb(0x4F, 0x51, 0x68));
                res["BrushNavHover"]            = new SolidColorBrush(Color.FromRgb(0xF5, 0xF3, 0xFF));
                res["BrushTableAlternate"]      = new SolidColorBrush(Color.FromRgb(0xFB, 0xFB, 0xFE));
            }
            else
            {
                res["BrushWindowBackground"]    = new SolidColorBrush(Color.FromRgb(0x0E, 0x12, 0x22));
                res["BrushSidebarBackground"]   = new SolidColorBrush(Color.FromRgb(0x13, 0x18, 0x2E));
                res["BrushSidebarBorder"]       = new SolidColorBrush(Color.FromRgb(0x21, 0x28, 0x45));
                res["BrushCardBackground"]      = new SolidColorBrush(Color.FromRgb(0x18, 0x1E, 0x38));
                res["BrushCardBorder"]          = new SolidColorBrush(Color.FromRgb(0x26, 0x2E, 0x52));
                res["BrushCardInnerBackground"] = new SolidColorBrush(Color.FromRgb(0x13, 0x18, 0x2E));
                res["BrushTextPrimary"]         = new SolidColorBrush(Color.FromRgb(0xF8, 0xF9, 0xFD));
                res["BrushTextSecondary"]       = new SolidColorBrush(Color.FromRgb(0x96, 0x9E, 0xBA));
                res["BrushTextMuted"]           = new SolidColorBrush(Color.FromRgb(0x68, 0x71, 0x92));
                res["BrushSoftLavender"]        = new SolidColorBrush(Color.FromRgb(0x26, 0x24, 0x54));
                res["BrushLavenderBadge"]       = new SolidColorBrush(Color.FromRgb(0x2E, 0x2B, 0x66));
                res["BrushNavInactive"]         = new SolidColorBrush(Color.FromRgb(0x96, 0x9E, 0xBA));
                res["BrushNavHover"]            = new SolidColorBrush(Color.FromRgb(0x21, 0x26, 0x46));
                res["BrushTableAlternate"]      = new SolidColorBrush(Color.FromRgb(0x14, 0x1A, 0x32));
            }

            ThemeChanged?.Invoke(null, theme);
        }

        public static void ToggleTheme()
        {
            SetTheme(CurrentTheme == AppTheme.Light ? AppTheme.Dark : AppTheme.Light);
        }
    }
}
