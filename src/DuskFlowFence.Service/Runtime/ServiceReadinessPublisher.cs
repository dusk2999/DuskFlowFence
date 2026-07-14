using System.Diagnostics;
using System.Reflection;
using DuskFlowFence.Recovery.Windows;

namespace DuskFlowFence.Service.Runtime;

public interface IServiceReadinessPublisher
{
    void PrepareForStartup();

    void PublishIpcReady();

    void ClearIpcReady();
}

/// <summary>
/// Publishes readiness only after durable bootstrap recovery has returned and
/// the service has acquired the first named-pipe instance. The marker is
/// removed whenever that pipe instance is no longer owned.
/// </summary>
public sealed class WindowsServiceReadinessPublisher : IServiceReadinessPublisher
{
    private readonly DuskFlowFenceProgramDataPaths _paths;
    private readonly IServiceStateDirectorySecurity _directorySecurity;
    private readonly AtomicServiceReadinessMarkerStore _store;
    private readonly TimeProvider _timeProvider;
    private readonly Guid _instanceId = Guid.NewGuid();
    private readonly int _processId;
    private readonly DateTimeOffset _processStartedAtUtc;
    private readonly string _serviceVersion;
    private bool _prepared;

    public WindowsServiceReadinessPublisher(
        DuskFlowFenceProgramDataPaths paths,
        IServiceStateDirectorySecurity directorySecurity,
        AtomicServiceReadinessMarkerStore store,
        TimeProvider timeProvider)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
        _directorySecurity = directorySecurity
            ?? throw new ArgumentNullException(nameof(directorySecurity));
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        using var process = Process.GetCurrentProcess();
        _processId = process.Id;
        _processStartedAtUtc = process.StartTime.ToUniversalTime();
        _serviceVersion = Assembly.GetExecutingAssembly().GetName().Version?.ToString()
            ?? throw new InvalidOperationException("The service version is unavailable.");
    }

    public void PrepareForStartup()
    {
        _directorySecurity.Prepare(_paths);
        _store.Delete();
        _prepared = true;
    }

    public void PublishIpcReady()
    {
        if (!_prepared)
        {
            throw new InvalidOperationException(
                "Service readiness cannot be published before startup preparation.");
        }

        _directorySecurity.Validate(_paths);
        _store.Publish(new ServiceReadinessMarker(
            ServiceReadinessMarker.CurrentSchemaVersion,
            _instanceId,
            _processId,
            _processStartedAtUtc,
            _timeProvider.GetUtcNow(),
            _serviceVersion,
            ServiceBootstrapRecoveryState.Clean,
            IpcFirstInstanceOwned: true));
    }

    public void ClearIpcReady()
    {
        if (_prepared)
        {
            _store.Delete(_instanceId);
        }
    }
}
