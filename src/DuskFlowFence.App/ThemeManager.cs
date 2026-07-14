using System.Windows.Media;
using Microsoft.Win32;

namespace DuskFlowFence.App;

internal static class ThemeManager
{
    public static void ApplySystemTheme(System.Windows.Application application)
    {
        ArgumentNullException.ThrowIfNull(application);
        if (System.Windows.SystemParameters.HighContrast)
        {
            Set(application, "DffBackgroundBrush", System.Windows.SystemColors.WindowBrush);
            Set(application, "DffCardBrush", System.Windows.SystemColors.ControlBrush);
            Set(application, "DffTextBrush", System.Windows.SystemColors.WindowTextBrush);
            Set(application, "DffMutedTextBrush", System.Windows.SystemColors.GrayTextBrush);
            Set(application, "DffBorderBrush", System.Windows.SystemColors.ActiveBorderBrush);
            Set(application, "DffAccentBrush", System.Windows.SystemColors.HighlightBrush);
            Set(application, "DffAccentSoftBrush", System.Windows.SystemColors.ControlBrush);
            Set(application, "DffDangerBrush", System.Windows.SystemColors.HighlightBrush);
            Set(application, "DffDangerSoftBrush", System.Windows.SystemColors.ControlBrush);
            Set(application, "DffSuccessBrush", System.Windows.SystemColors.HighlightBrush);
            Set(application, "DffInputBrush", System.Windows.SystemColors.WindowBrush);
            return;
        }

        if (UsesLightAppsTheme())
        {
            ApplyPalette(application, new Dictionary<string, string>
            {
                ["DffBackgroundBrush"] = "#F5F7FA",
                ["DffCardBrush"] = "#FFFFFF",
                ["DffTextBrush"] = "#18212B",
                ["DffMutedTextBrush"] = "#5F6B78",
                ["DffBorderBrush"] = "#DCE2E8",
                ["DffAccentBrush"] = "#276EF1",
                ["DffAccentSoftBrush"] = "#EAF1FF",
                ["DffDangerBrush"] = "#B42318",
                ["DffDangerSoftBrush"] = "#FFF0EE",
                ["DffSuccessBrush"] = "#067647",
                ["DffInputBrush"] = "#FFFFFF",
            });
        }
        else
        {
            ApplyPalette(application, new Dictionary<string, string>
            {
                ["DffBackgroundBrush"] = "#11151B",
                ["DffCardBrush"] = "#1B222C",
                ["DffTextBrush"] = "#F3F6FA",
                ["DffMutedTextBrush"] = "#A9B4C0",
                ["DffBorderBrush"] = "#344050",
                ["DffAccentBrush"] = "#72A7FF",
                ["DffAccentSoftBrush"] = "#203554",
                ["DffDangerBrush"] = "#FF7A70",
                ["DffDangerSoftBrush"] = "#4B2729",
                ["DffSuccessBrush"] = "#5DDAA5",
                ["DffInputBrush"] = "#141A22",
            });
        }
    }

    private static bool UsesLightAppsTheme()
    {
        using var key = Registry.CurrentUser.OpenSubKey(
            @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
        return key?.GetValue("AppsUseLightTheme") is not int value || value != 0;
    }

    private static void ApplyPalette(
        System.Windows.Application application,
        IReadOnlyDictionary<string, string> colors)
    {
        foreach (var (key, value) in colors)
        {
            var color = (System.Windows.Media.Color)System.Windows.Media.ColorConverter
                .ConvertFromString(value);
            var brush = new System.Windows.Media.SolidColorBrush(color);
            brush.Freeze();
            Set(application, key, brush);
        }
    }

    private static void Set(
        System.Windows.Application application,
        string key,
        System.Windows.Media.Brush brush)
    {
        application.Resources[key] = brush;
    }
}
