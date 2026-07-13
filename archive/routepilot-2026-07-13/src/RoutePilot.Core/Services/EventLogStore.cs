namespace RoutePilot.Core.Services;

public static class EventLogStore
{
    public static async Task AppendAsync(string path, string message, CancellationToken cancellationToken)
    {
        var fullPath = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var line = $"{DateTime.UtcNow:O} {message}{Environment.NewLine}";
        await File.AppendAllTextAsync(fullPath, line, cancellationToken);
    }
}
