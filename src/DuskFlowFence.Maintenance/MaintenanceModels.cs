using System.Collections.Immutable;

namespace DuskFlowFence.Maintenance;

internal static class MaintenanceExitCodes
{
    internal const int Success = 0;
    internal const int Conflict = 1;
    internal const int UsageOrNotAdministrator = 2;
    internal const int Failure = 3;
}

internal static class SetupMaintenanceExitCodes
{
    internal const int Success = 0;
    internal const int ServiceDoesNotExist = 3;
    internal const int Usage = 64;
    internal const int Failure = 70;
}

internal enum MaintenanceCommandKind
{
    Status,
    Restore,
    VerifyClean,
    VerifyIdle,
}

internal enum MaintenanceOutputFormat
{
    Human,
    Json,
}

internal sealed record MaintenanceInvocation(
    MaintenanceCommandKind Command,
    MaintenanceOutputFormat OutputFormat);

internal enum MaintenanceServiceState
{
    Missing,
    Stopped,
    Running,
    StartPending,
    StopPending,
    Paused,
    PausePending,
    ContinuePending,
    Unknown,
}

internal sealed record MaintenanceServiceSnapshot(
    MaintenanceServiceState State,
    bool CanStop,
    string Detail)
{
    internal bool Exists => State != MaintenanceServiceState.Missing;

    internal bool IsStopped => State is MaintenanceServiceState.Missing
        or MaintenanceServiceState.Stopped;
}

internal enum MaintenanceFindingSeverity
{
    Information,
    Residue,
    Conflict,
    Failure,
}

internal sealed record MaintenanceFinding(
    string Code,
    MaintenanceFindingSeverity Severity,
    string Message,
    string? Path = null);

internal sealed record MaintenanceInspection(
    MaintenanceServiceSnapshot Service,
    bool DnsCheckpointPresent,
    bool RecoveryJournalPresent,
    ImmutableArray<MaintenanceFinding> Findings)
{
    internal bool HasFailure => Findings.Any(static finding =>
        finding.Severity == MaintenanceFindingSeverity.Failure);

    internal bool HasConflict => Findings.Any(static finding =>
        finding.Severity == MaintenanceFindingSeverity.Conflict);

    internal bool HasResidue => DnsCheckpointPresent
        || RecoveryJournalPresent
        || Findings.Any(static finding =>
            finding.Severity == MaintenanceFindingSeverity.Residue);

    internal bool IsClean => !HasFailure && !HasConflict && !HasResidue;
}

internal sealed record OfflineRecoveryResult(
    ImmutableArray<MaintenanceFinding> Findings)
{
    internal static OfflineRecoveryResult Clean { get; } = new([]);

    internal bool HasFailure => Findings.Any(static finding =>
        finding.Severity == MaintenanceFindingSeverity.Failure);

    internal bool HasConflict => Findings.Any(static finding =>
        finding.Severity == MaintenanceFindingSeverity.Conflict);
}

internal sealed record MaintenanceReport(
    string Operation,
    DateTimeOffset CapturedAt,
    MaintenanceServiceSnapshot Service,
    bool DnsCheckpointPresent,
    bool RecoveryJournalPresent,
    bool IsClean,
    ImmutableArray<MaintenanceFinding> Findings);

internal interface IAdministratorProbe
{
    bool IsAdministrator();
}

internal interface IMaintenanceServiceController
{
    ValueTask<MaintenanceServiceSnapshot> InspectAsync(
        CancellationToken cancellationToken = default);

    ValueTask<MaintenanceServiceSnapshot> StopAndWaitAsync(
        TimeSpan timeout,
        CancellationToken cancellationToken = default);
}

internal interface IMaintenanceStateInspector
{
    ValueTask<MaintenanceInspection> InspectAsync(
        MaintenanceServiceSnapshot service,
        CancellationToken cancellationToken = default);
}

internal interface IOfflineRecoveryExecutor
{
    ValueTask<OfflineRecoveryResult> RestoreAsync(
        CancellationToken cancellationToken = default);
}
