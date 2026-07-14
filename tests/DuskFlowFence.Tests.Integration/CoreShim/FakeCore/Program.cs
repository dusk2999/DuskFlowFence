using System.Text.Json;

var configIndex = Array.FindIndex(args, static argument => string.Equals(argument, "-c", StringComparison.Ordinal));
if (configIndex < 0 || configIndex + 1 >= args.Length)
{
    return 64;
}

var configuration = JsonSerializer.Deserialize<FakeCoreConfiguration>(
    await File.ReadAllTextAsync(args[configIndex + 1]).ConfigureAwait(false));
if (configuration is null || string.IsNullOrWhiteSpace(configuration.LogPath))
{
    return 65;
}

var isCheck = string.Equals(args[0], "check", StringComparison.Ordinal)
    || args.Contains("-test", StringComparer.Ordinal);
var entry = JsonSerializer.Serialize(new FakeCoreLogEntry(isCheck ? "check" : "run", Environment.ProcessId, args));
await File.AppendAllTextAsync(configuration.LogPath, entry + Environment.NewLine).ConfigureAwait(false);

if (isCheck)
{
    return configuration.Valid ? 0 : 23;
}

if (!string.IsNullOrWhiteSpace(configuration.PidPath))
{
    await File.WriteAllTextAsync(
        configuration.PidPath,
        Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture)).ConfigureAwait(false);
}

if (configuration.Wait)
{
    await Task.Delay(Timeout.InfiniteTimeSpan).ConfigureAwait(false);
}

return configuration.RunExitCode;

internal sealed record FakeCoreConfiguration(
    bool Valid,
    string LogPath,
    string? PidPath,
    bool Wait,
    int RunExitCode);

internal sealed record FakeCoreLogEntry(string Phase, int ProcessId, string[] Arguments);
