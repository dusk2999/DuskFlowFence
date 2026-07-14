using DuskFlowFence.Ipc;
using DuskFlowFence.Network.Abstractions;
using DuskFlowFence.Service.Coordination;
using DuskFlowFence.Service.Runtime;

namespace DuskFlowFence.Service;

public sealed partial class Worker : BackgroundService
{
    private readonly ProtectionCoordinator _coordinator;
    private readonly IProtectionActionExecutor _actionExecutor;
    private readonly WindowsServiceIpcHost _ipcHost;
    private readonly UiLeaseRecoveryMonitor _leaseMonitor;
    private readonly INetworkChangeMonitor _networkChanges;
    private readonly IV2rayNChangeMonitor _v2rayNChanges;
    private readonly IServicePowerEventMonitor _powerEvents;
    private readonly FormalEvidenceCommandMonitor _formalEvidenceCommands;
    private readonly ServiceLeaseManager _leaseManager;
    private readonly IHostApplicationLifetime _applicationLifetime;
    private readonly ILogger<Worker> _logger;

    public Worker(
        ProtectionCoordinator coordinator,
        IProtectionActionExecutor actionExecutor,
        WindowsServiceIpcHost ipcHost,
        UiLeaseRecoveryMonitor leaseMonitor,
        INetworkChangeMonitor networkChanges,
        IV2rayNChangeMonitor v2rayNChanges,
        IServicePowerEventMonitor powerEvents,
        FormalEvidenceCommandMonitor formalEvidenceCommands,
        ServiceLeaseManager leaseManager,
        IHostApplicationLifetime applicationLifetime,
        ILogger<Worker> logger)
    {
        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _actionExecutor = actionExecutor
            ?? throw new ArgumentNullException(nameof(actionExecutor));
        _ipcHost = ipcHost ?? throw new ArgumentNullException(nameof(ipcHost));
        _leaseMonitor = leaseMonitor ?? throw new ArgumentNullException(nameof(leaseMonitor));
        _networkChanges = networkChanges
            ?? throw new ArgumentNullException(nameof(networkChanges));
        _v2rayNChanges = v2rayNChanges
            ?? throw new ArgumentNullException(nameof(v2rayNChanges));
        _powerEvents = powerEvents ?? throw new ArgumentNullException(nameof(powerEvents));
        _formalEvidenceCommands = formalEvidenceCommands
            ?? throw new ArgumentNullException(nameof(formalEvidenceCommands));
        _leaseManager = leaseManager ?? throw new ArgumentNullException(nameof(leaseManager));
        _applicationLifetime = applicationLifetime
            ?? throw new ArgumentNullException(nameof(applicationLifetime));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await RunRuntimeAsync(stoppingToken).ConfigureAwait(false);
    }

    private async Task RunRuntimeAsync(CancellationToken stoppingToken)
    {
        using var runtimeCancellation = new CancellationTokenSource();
        var token = runtimeCancellation.Token;
        var coordinatorTask = _coordinator.RunAsync(token);
        var criticalTasks = new[]
        {
            coordinatorTask,
            _ipcHost.RunAsync(token),
            _leaseMonitor.RunAsync(token),
            WatchNetworkChangesAsync(token),
            WatchV2rayNChangesAsync(token),
            WatchPowerEventsAsync(token),
            WatchPeriodicReconciliationAsync(token),
            _formalEvidenceCommands.RunAsync(token),
        };
        var stopTask = Task.Delay(Timeout.InfiniteTimeSpan, stoppingToken);
        Exception? criticalFailure = null;
        try
        {
            var completed = await Task.WhenAny(criticalTasks.Append(stopTask))
                .ConfigureAwait(false);
            if (completed != stopTask)
            {
                if (completed.IsFaulted)
                {
                    criticalFailure = completed.Exception?.GetBaseException()
                        ?? new InvalidOperationException(
                            "A critical service task failed without an exception.");
                }
                else
                {
                    criticalFailure = new InvalidOperationException(
                        "A critical service task stopped unexpectedly.");
                }

                LogCriticalTaskStopped(_logger, criticalFailure);
                _applicationLifetime.StopApplication();
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
        finally
        {
            try
            {
                _ = await WorkerStopRecoverySequence.RunAsync(
                    coordinatorTask,
                    _coordinator.ExitAndRestoreAsync,
                    _actionExecutor.RecoverUnfinishedSessionAsync,
                    runtimeCancellation.Cancel).ConfigureAwait(false);
            }
            catch (Exception exception) when (
                exception is not OutOfMemoryException
                && exception is not StackOverflowException)
            {
                LogStopRecoveryFailed(_logger, exception);
                criticalFailure ??= exception;
            }

            runtimeCancellation.Cancel();
            try
            {
                await Task.WhenAll(criticalTasks).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception exception) when (
                exception is not OutOfMemoryException
                && exception is not StackOverflowException)
            {
                criticalFailure ??= exception;
            }
        }

        if (criticalFailure is not null)
        {
            throw new InvalidOperationException(
                "DuskFlowFence stopped after a critical runtime failure; recovery was attempted.",
                criticalFailure);
        }
    }

    private async Task WatchNetworkChangesAsync(CancellationToken cancellationToken)
    {
        await foreach (var change in _networkChanges.WatchAsync(cancellationToken)
                           .ConfigureAwait(false))
        {
            if (change.AffectsPhysicalTopology is false)
            {
                // Core/TUN lifecycle events are already constrained by the
                // pre-guarded core identities. Re-observe them without
                // invalidating the in-flight WFP generation; otherwise our own
                // supervised restart would recursively restart itself.
                _coordinator.QueueObservation();
            }
            else
            {
                await _coordinator.ProcessNetworkChangeAsync(cancellationToken)
                    .ConfigureAwait(false);
            }
        }
    }

    private async Task WatchV2rayNChangesAsync(CancellationToken cancellationToken)
    {
        await foreach (var _ in _v2rayNChanges.WatchAsync(cancellationToken)
                           .ConfigureAwait(false))
        {
            // CoreShim already patches and approves ordinary same-core reloads.
            // A plain observation lets the durable runtime fingerprint rebuild
            // only when the core path/kind/topology actually changed. Promoting
            // every PID restart to a forced epoch would self-trigger forever,
            // because supervision intentionally restarts the managed core.
            _coordinator.QueueObservation();
        }
    }

    private async Task WatchPowerEventsAsync(CancellationToken cancellationToken)
    {
        await foreach (var powerEvent in _powerEvents.WatchAsync(cancellationToken)
                           .ConfigureAwait(false))
        {
            if (powerEvent == ServicePowerEvent.Suspending)
            {
                _leaseManager.PauseExpirationForSystemSuspend();
                await _coordinator.ProcessSystemSuspendAsync(cancellationToken)
                    .ConfigureAwait(false);
            }
            else
            {
                _leaseManager.ResumeExpirationAfterSystemSuspend();
                await _coordinator.ProcessSystemResumeAsync(cancellationToken)
                    .ConfigureAwait(false);
            }
        }
    }

    private async Task WatchPeriodicReconciliationAsync(
        CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
        await PeriodicReconciliationLoop.RunAsync(
            timer.WaitForNextTickAsync,
            _coordinator.QueueObservation,
            cancellationToken).ConfigureAwait(false);
    }

    [LoggerMessage(
        EventId = 2001,
        Level = LogLevel.Critical,
        Message = "A critical service runtime task stopped; fail-closed recovery is starting.")]
    private static partial void LogCriticalTaskStopped(
        ILogger logger,
        Exception exception);

    [LoggerMessage(
        EventId = 2002,
        Level = LogLevel.Critical,
        Message = "Service stop recovery did not complete; the durable journal was retained.")]
    private static partial void LogStopRecoveryFailed(
        ILogger logger,
        Exception exception);
}
