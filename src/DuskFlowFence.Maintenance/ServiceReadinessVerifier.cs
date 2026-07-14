using System.Diagnostics;
using DuskFlowFence.Recovery.Windows;

namespace DuskFlowFence.Maintenance;

internal sealed record ServiceProcessObservation(
    bool IsRunning,
    int ProcessId,
    DateTimeOffset ProcessStartedAtUtc);

internal interface IServiceReadinessPlatform
{
    DateTimeOffset UtcNow { get; }

    ServiceProcessObservation ObserveServiceProcess();

    ServiceReadinessMarker? ReadSecureMarker();

    ValueTask DelayAsync(TimeSpan delay, CancellationToken cancellationToken);
}

internal sealed class ServiceReadinessVerifier
{
    internal static readonly TimeSpan DefaultStableRunningDuration =
        TimeSpan.FromSeconds(3);
    internal static readonly TimeSpan DefaultPollInterval =
        TimeSpan.FromMilliseconds(250);
    private static readonly TimeSpan MaximumMarkerAge = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan ClockTolerance = TimeSpan.FromSeconds(2);
    private readonly IServiceReadinessPlatform _platform;
    private readonly TimeSpan _stableRunningDuration;
    private readonly TimeSpan _pollInterval;

    internal ServiceReadinessVerifier(
        IServiceReadinessPlatform platform,
        TimeSpan? stableRunningDuration = null,
        TimeSpan? pollInterval = null)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _stableRunningDuration = stableRunningDuration
            ?? DefaultStableRunningDuration;
        _pollInterval = pollInterval ?? DefaultPollInterval;
        if (_stableRunningDuration <= TimeSpan.Zero || _pollInterval <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(stableRunningDuration),
                "Readiness intervals must be positive.");
        }
    }

    internal async Task WaitAsync(
        string expectedServiceVersion,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedServiceVersion);
        if (timeout <= _stableRunningDuration)
        {
            throw new ArgumentOutOfRangeException(
                nameof(timeout),
                "The readiness timeout must exceed the stable-running interval.");
        }

        var deadline = _platform.UtcNow + timeout;
        (int ProcessId, DateTimeOffset StartedAtUtc)? stableProcess = null;
        DateTimeOffset stableSince = default;
        var lastReason = "the service did not reach Running";
        while (_platform.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var now = _platform.UtcNow;
            var process = _platform.ObserveServiceProcess();
            if (!process.IsRunning
                || process.ProcessId <= 0
                || process.ProcessStartedAtUtc == default)
            {
                stableProcess = null;
                lastReason = "the SCM service was not Running with a live process";
            }
            else
            {
                var identity = (process.ProcessId, process.ProcessStartedAtUtc);
                if (stableProcess != identity)
                {
                    stableProcess = identity;
                    stableSince = now;
                }

                var marker = _platform.ReadSecureMarker();
                if (!Matches(
                        marker,
                        process,
                        expectedServiceVersion,
                        now,
                        out lastReason))
                {
                    // The PID stability window remains useful while the service
                    // completes bootstrap and creates the trusted pipe.
                }
                else if (now - stableSince >= _stableRunningDuration)
                {
                    return;
                }
            }

            var remaining = deadline - _platform.UtcNow;
            if (remaining <= TimeSpan.Zero)
            {
                break;
            }

            await _platform.DelayAsync(
                remaining < _pollInterval ? remaining : _pollInterval,
                cancellationToken).ConfigureAwait(false);
        }

        throw new TimeoutException(
            $"DuskFlowFence service readiness was not proven before timeout: {lastReason}.");
    }

    private static bool Matches(
        ServiceReadinessMarker? marker,
        ServiceProcessObservation process,
        string expectedServiceVersion,
        DateTimeOffset now,
        out string reason)
    {
        if (marker is null)
        {
            reason = "the protected readiness marker is absent";
            return false;
        }

        if (marker.SchemaVersion != ServiceReadinessMarker.CurrentSchemaVersion
            || marker.InstanceId == Guid.Empty
            || marker.BootstrapRecovery != ServiceBootstrapRecoveryState.Clean
            || !marker.IpcFirstInstanceOwned)
        {
            reason = "the readiness marker does not attest clean recovery and IPC ownership";
            return false;
        }

        if (marker.ProcessId != process.ProcessId)
        {
            reason = "the readiness marker belongs to another process";
            return false;
        }

        if (marker.ProcessStartedAtUtc != process.ProcessStartedAtUtc)
        {
            reason = "the readiness marker belongs to another PID lifetime";
            return false;
        }

        if (!string.Equals(
                marker.ServiceVersion,
                expectedServiceVersion,
                StringComparison.Ordinal))
        {
            reason = "the readiness marker version does not match the installed service";
            return false;
        }

        if (marker.PublishedAtUtc < process.ProcessStartedAtUtc - ClockTolerance
            || marker.PublishedAtUtc > now + ClockTolerance
            || now - marker.PublishedAtUtc > MaximumMarkerAge)
        {
            reason = "the readiness marker is stale or outside the current service lifetime";
            return false;
        }

        reason = string.Empty;
        return true;
    }
}

internal sealed class WindowsServiceReadinessPlatform : IServiceReadinessPlatform
{
    private readonly AtomicServiceReadinessMarkerStore _markerStore;
    private readonly IServiceStateDirectorySecurity _directorySecurity;
    private readonly DuskFlowFenceProgramDataPaths _paths;
    private readonly TimeProvider _timeProvider;

    internal WindowsServiceReadinessPlatform(
        AtomicServiceReadinessMarkerStore markerStore,
        IServiceStateDirectorySecurity directorySecurity,
        DuskFlowFenceProgramDataPaths paths,
        TimeProvider timeProvider)
    {
        _markerStore = markerStore ?? throw new ArgumentNullException(nameof(markerStore));
        _directorySecurity = directorySecurity
            ?? throw new ArgumentNullException(nameof(directorySecurity));
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
    }

    public DateTimeOffset UtcNow => _timeProvider.GetUtcNow();

    public ServiceProcessObservation ObserveServiceProcess() =>
        WindowsServiceMaintenance.ObserveProcess();

    public ServiceReadinessMarker? ReadSecureMarker()
    {
        if (!File.Exists(_paths.ServiceReadinessPath))
        {
            return null;
        }

        _directorySecurity.Validate(_paths);
        return _markerStore.Read();
    }

    public ValueTask DelayAsync(
        TimeSpan delay,
        CancellationToken cancellationToken) =>
        new(Task.Delay(delay, _timeProvider, cancellationToken));

    internal static string ReadExpectedServiceVersion(string serviceBinary)
    {
        var version = FileVersionInfo.GetVersionInfo(serviceBinary).FileVersion;
        return string.IsNullOrWhiteSpace(version)
            ? throw new InvalidDataException(
                "The installed service does not expose a file version for readiness verification.")
            : version;
    }
}
