using System.Diagnostics;
using System.Runtime.CompilerServices;

namespace DuskFlowFence.Service.Runtime;

public interface IV2rayNChangeMonitor
{
    IAsyncEnumerable<string> WatchAsync(
        CancellationToken cancellationToken = default);
}

public sealed class V2rayNChangeMonitor(
    TimeProvider timeProvider,
    TimeSpan pollInterval) : IV2rayNChangeMonitor
{
    private readonly TimeProvider _timeProvider = timeProvider
        ?? throw new ArgumentNullException(nameof(timeProvider));
    private readonly TimeSpan _pollInterval = pollInterval >= TimeSpan.FromSeconds(1)
        && pollInterval <= TimeSpan.FromSeconds(30)
            ? pollInterval
            : throw new ArgumentOutOfRangeException(nameof(pollInterval));

    public async IAsyncEnumerable<string> WatchAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var previous = CaptureFingerprint();
        while (!cancellationToken.IsCancellationRequested)
        {
            await Task.Delay(_pollInterval, _timeProvider, cancellationToken)
                .ConfigureAwait(false);
            var current = CaptureFingerprint();
            if (!string.Equals(current, previous, StringComparison.Ordinal))
            {
                previous = current;
                yield return current;
            }
        }
    }

    private static string CaptureFingerprint()
    {
        var names = new[] { "v2rayN", "xray", "sing-box", "sing_box" };
        var entries = new List<string>();
        foreach (var name in names)
        {
            foreach (var process in Process.GetProcessesByName(name))
            {
                using (process)
                {
                    try
                    {
                        entries.Add(string.Concat(
                            name,
                            ':',
                            process.Id.ToString(
                                System.Globalization.CultureInfo.InvariantCulture),
                            ':',
                            process.StartTime.ToUniversalTime().Ticks.ToString(
                                System.Globalization.CultureInfo.InvariantCulture)));
                    }
                    catch (Exception exception) when (
                        exception is InvalidOperationException
                            or System.ComponentModel.Win32Exception
                            or NotSupportedException)
                    {
                    }
                }
            }
        }

        entries.Sort(StringComparer.Ordinal);
        return string.Join('|', entries);
    }
}
