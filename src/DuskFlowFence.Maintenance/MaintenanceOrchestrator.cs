using System.Collections.Immutable;

namespace DuskFlowFence.Maintenance;

internal sealed class MaintenanceOrchestrator
{
    private readonly IMaintenanceServiceController _service;
    private readonly IMaintenanceStateInspector _inspector;
    private readonly IOfflineRecoveryExecutor _offlineRecovery;
    private readonly TimeSpan _serviceStopTimeout;

    internal MaintenanceOrchestrator(
        IMaintenanceServiceController service,
        IMaintenanceStateInspector inspector,
        IOfflineRecoveryExecutor offlineRecovery,
        TimeSpan? serviceStopTimeout = null)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
        _inspector = inspector ?? throw new ArgumentNullException(nameof(inspector));
        _offlineRecovery = offlineRecovery
            ?? throw new ArgumentNullException(nameof(offlineRecovery));
        _serviceStopTimeout = serviceStopTimeout ?? TimeSpan.FromSeconds(90);
        if (_serviceStopTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(serviceStopTimeout));
        }
    }

    internal async ValueTask<(int ExitCode, MaintenanceReport Report)> ExecuteAsync(
        MaintenanceCommandKind command,
        CancellationToken cancellationToken = default)
    {
        return command switch
        {
            MaintenanceCommandKind.Status => await InspectOnlyAsync(
                "status",
                verifyClean: false,
                cancellationToken).ConfigureAwait(false),
            MaintenanceCommandKind.VerifyClean => await InspectOnlyAsync(
                "verify-clean",
                verifyClean: true,
                cancellationToken).ConfigureAwait(false),
            MaintenanceCommandKind.VerifyIdle => await VerifyIdleAsync(
                cancellationToken).ConfigureAwait(false),
            MaintenanceCommandKind.Restore => await RestoreAsync(cancellationToken)
                .ConfigureAwait(false),
            _ => throw new ArgumentOutOfRangeException(nameof(command)),
        };
    }

    private async ValueTask<(int ExitCode, MaintenanceReport Report)> VerifyIdleAsync(
        CancellationToken cancellationToken)
    {
        var service = await _service.InspectAsync(cancellationToken).ConfigureAwait(false);
        var inspection = await _inspector.InspectAsync(service, cancellationToken)
            .ConfigureAwait(false);
        var idleFindings = inspection.Findings
            .Where(static finding => !string.Equals(
                finding.Code,
                "service.not-stopped",
                StringComparison.Ordinal))
            .ToImmutableArray();
        var idleInspection = inspection with { Findings = idleFindings };
        var isIdle = service.State == MaintenanceServiceState.Running
            && !idleInspection.DnsCheckpointPresent
            && !idleInspection.RecoveryJournalPresent
            && idleInspection.IsClean;
        var exitCode = idleInspection.HasFailure
            ? MaintenanceExitCodes.Failure
            : idleInspection.HasConflict || !isIdle
                ? MaintenanceExitCodes.Conflict
                : MaintenanceExitCodes.Success;
        return (exitCode, CreateReport("verify-idle", idleInspection, isIdle));
    }

    private async ValueTask<(int ExitCode, MaintenanceReport Report)> InspectOnlyAsync(
        string operation,
        bool verifyClean,
        CancellationToken cancellationToken)
    {
        var service = await _service.InspectAsync(cancellationToken).ConfigureAwait(false);
        var inspection = await _inspector.InspectAsync(service, cancellationToken)
            .ConfigureAwait(false);
        var exitCode = inspection.HasFailure
            ? MaintenanceExitCodes.Failure
            : inspection.HasConflict || (verifyClean && !inspection.IsClean)
                ? MaintenanceExitCodes.Conflict
                : MaintenanceExitCodes.Success;
        return (exitCode, CreateReport(operation, inspection));
    }

    private async ValueTask<(int ExitCode, MaintenanceReport Report)> RestoreAsync(
        CancellationToken cancellationToken)
    {
        var service = await _service.InspectAsync(cancellationToken).ConfigureAwait(false);
        if (!service.IsStopped)
        {
            service = await _service.StopAndWaitAsync(
                _serviceStopTimeout,
                cancellationToken).ConfigureAwait(false);
        }

        if (!service.IsStopped)
        {
            var failure = new MaintenanceInspection(
                service,
                DnsCheckpointPresent: false,
                RecoveryJournalPresent: false,
                [new MaintenanceFinding(
                    "service.stop-not-confirmed",
                    MaintenanceFindingSeverity.Failure,
                    "服务未确认停止，拒绝进行离线恢复。")]);
            return (MaintenanceExitCodes.Failure, CreateReport("restore", failure));
        }

        var afterServiceStop = await _inspector.InspectAsync(service, cancellationToken)
            .ConfigureAwait(false);
        if (afterServiceStop.HasFailure)
        {
            return (MaintenanceExitCodes.Failure, CreateReport("restore", afterServiceStop));
        }

        if (afterServiceStop.IsClean)
        {
            return (MaintenanceExitCodes.Success, CreateReport("restore", afterServiceStop));
        }

        var recovery = await _offlineRecovery.RestoreAsync(cancellationToken)
            .ConfigureAwait(false);
        var finalInspection = await _inspector.InspectAsync(service, cancellationToken)
            .ConfigureAwait(false);
        var merged = finalInspection with
        {
            Findings = recovery.Findings.AddRange(finalInspection.Findings),
        };
        var exitCode = recovery.HasFailure || merged.HasFailure
            ? MaintenanceExitCodes.Failure
            : recovery.HasConflict || !merged.IsClean
                ? MaintenanceExitCodes.Conflict
                : MaintenanceExitCodes.Success;
        return (exitCode, CreateReport("restore", merged));
    }

    private static MaintenanceReport CreateReport(
        string operation,
        MaintenanceInspection inspection,
        bool? isCleanOverride = null)
    {
        return new MaintenanceReport(
            operation,
            DateTimeOffset.UtcNow,
            inspection.Service,
            inspection.DnsCheckpointPresent,
            inspection.RecoveryJournalPresent,
            isCleanOverride ?? inspection.IsClean,
            inspection.Findings);
    }
}
