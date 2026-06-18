namespace RoutePilot.Core.Services;

public static class AppPaths
{
    public static string ConfigPath { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        "RoutePilot",
        "config.json");

    public static string EventLogPath { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "RoutePilot",
        "logs",
        "events.log");
}
