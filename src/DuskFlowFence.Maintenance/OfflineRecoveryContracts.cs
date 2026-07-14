using System.Collections.Immutable;

namespace DuskFlowFence.Maintenance;

internal enum ManagedArtifactKind
{
    DnsBrokerSessionConfiguration,
    DirectRelaySessionConfiguration,
    V2rayNPatchedRuntimeConfiguration,
    CoreShimSessionFile,
}

internal sealed record ManagedHashArtifact(
    string Path,
    string AppliedSha256,
    ManagedArtifactKind Kind);

internal enum RecordedProcessKind
{
    DnsBroker,
    DirectRelay,
    CoreShim,
}

internal sealed record RecordedProcessIdentity(
    int ProcessId,
    RecordedProcessKind Kind,
    string ExecutablePath,
    string ExecutableSha256,
    DateTimeOffset StartedAtUtc);

internal sealed record CoreSwapRecoveryRecord(
    Guid TransactionId,
    string CoreKind,
    string V2rayNVersion,
    string CorePath,
    string BackupPath,
    string BaselineSha256,
    string AppliedSha256,
    string Stage,
    DateTimeOffset WrittenAtUtc,
    string? CurrentSha256);

internal sealed record OfflineRuntimeRecoveryPlan(
    bool JournalPresent,
    ImmutableArray<MaintenanceFinding> PreflightFindings,
    ImmutableArray<ulong> RecordedWfpFilterIds,
    ImmutableArray<RecordedProcessIdentity> Processes,
    CoreSwapRecoveryRecord? CoreSwap,
    ManagedHashArtifact? CoreShimSession,
    ImmutableArray<ManagedHashArtifact> ManagedArtifacts);

internal sealed record ComponentRecoveryResult(
    ImmutableArray<MaintenanceFinding> Findings)
{
    internal static ComponentRecoveryResult Clean { get; } = new([]);

    internal bool HasFailure => Findings.Any(static finding =>
        finding.Severity == MaintenanceFindingSeverity.Failure);

    internal bool HasConflict => Findings.Any(static finding =>
        finding.Severity == MaintenanceFindingSeverity.Conflict);

    internal static ComponentRecoveryResult Merge(
        params ComponentRecoveryResult[] results)
    {
        return new ComponentRecoveryResult(
            results.SelectMany(static result => result.Findings).ToImmutableArray());
    }
}

internal interface IOfflineRuntimeCheckpointStore
{
    ValueTask<OfflineRuntimeRecoveryPlan> LoadAsync(
        CancellationToken cancellationToken = default);

    ValueTask MarkRecoveringAsync(CancellationToken cancellationToken = default);

    ValueTask PersistCoreSwapAsync(
        CoreSwapRecoveryRecord record,
        CancellationToken cancellationToken = default);

    ValueTask MarkConflictAsync(
        string code,
        CancellationToken cancellationToken = default);

    ValueTask MarkRestoredAndDeleteAsync(
        CancellationToken cancellationToken = default);
}

internal interface IOwnedWfpObjectInspector
{
    ValueTask<ComponentRecoveryResult> VerifyAbsentAsync(
        IReadOnlyCollection<ulong> recordedFilterIds,
        CancellationToken cancellationToken = default);
}

internal interface IRecordedProcessCleaner
{
    ValueTask<ComponentRecoveryResult> RestoreAsync(
        IReadOnlyCollection<RecordedProcessIdentity> processes,
        CancellationToken cancellationToken = default);
}

internal interface ICoreSwapRestorer
{
    ValueTask<ComponentRecoveryResult> RestoreAsync(
        CoreSwapRecoveryRecord? record,
        Func<CoreSwapRecoveryRecord, CancellationToken, ValueTask> persist,
        CancellationToken cancellationToken = default);
}

internal interface IManagedArtifactCleaner
{
    ValueTask<ComponentRecoveryResult> RestoreAsync(
        IReadOnlyCollection<ManagedHashArtifact> artifacts,
        CancellationToken cancellationToken = default);
}

internal interface IDnsCheckpointRestorer
{
    ValueTask<ComponentRecoveryResult> RestoreAsync(
        CancellationToken cancellationToken = default);
}
