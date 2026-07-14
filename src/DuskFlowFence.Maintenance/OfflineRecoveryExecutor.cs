using System.Collections.Immutable;

namespace DuskFlowFence.Maintenance;

internal sealed class OfflineRecoveryExecutor : IOfflineRecoveryExecutor
{
    private readonly IOfflineRuntimeCheckpointStore _runtime;
    private readonly IOwnedWfpObjectInspector _wfp;
    private readonly IRecordedProcessCleaner _processes;
    private readonly ICoreSwapRestorer _core;
    private readonly IManagedArtifactCleaner _artifacts;
    private readonly IDnsCheckpointRestorer _dns;

    internal OfflineRecoveryExecutor(
        IOfflineRuntimeCheckpointStore runtime,
        IOwnedWfpObjectInspector wfp,
        IRecordedProcessCleaner processes,
        ICoreSwapRestorer core,
        IManagedArtifactCleaner artifacts,
        IDnsCheckpointRestorer dns)
    {
        _runtime = runtime ?? throw new ArgumentNullException(nameof(runtime));
        _wfp = wfp ?? throw new ArgumentNullException(nameof(wfp));
        _processes = processes ?? throw new ArgumentNullException(nameof(processes));
        _core = core ?? throw new ArgumentNullException(nameof(core));
        _artifacts = artifacts ?? throw new ArgumentNullException(nameof(artifacts));
        _dns = dns ?? throw new ArgumentNullException(nameof(dns));
    }

    public async ValueTask<OfflineRecoveryResult> RestoreAsync(
        CancellationToken cancellationToken = default)
    {
        var plan = await _runtime.LoadAsync(cancellationToken).ConfigureAwait(false);

        // DNS must not even be opened until a read-only WFP inspection proves
        // that the service's dynamic objects are gone.
        var wfp = await _wfp.VerifyAbsentAsync(
            plan.RecordedWfpFilterIds,
            cancellationToken).ConfigureAwait(false);
        if (wfp.HasFailure || wfp.HasConflict)
        {
            if (plan.JournalPresent)
            {
                await _runtime.MarkConflictAsync(
                    "maintenance.wfp-still-active",
                    cancellationToken).ConfigureAwait(false);
            }

            return new OfflineRecoveryResult(wfp.Findings);
        }

        var preflight = new ComponentRecoveryResult(plan.PreflightFindings);
        if (preflight.HasFailure || preflight.HasConflict)
        {
            if (plan.JournalPresent)
            {
                await _runtime.MarkConflictAsync(
                    FirstConflictCode(preflight.Findings),
                    cancellationToken).ConfigureAwait(false);
            }

            return new OfflineRecoveryResult(
                wfp.Findings.AddRange(preflight.Findings));
        }

        if (plan.JournalPresent)
        {
            await _runtime.MarkRecoveringAsync(cancellationToken).ConfigureAwait(false);
        }

        var processResult = await _processes.RestoreAsync(
            plan.Processes,
            cancellationToken).ConfigureAwait(false);
        if (processResult.HasFailure || processResult.HasConflict)
        {
            if (plan.JournalPresent)
            {
                await _runtime.MarkConflictAsync(
                    FirstConflictCode(processResult.Findings),
                    cancellationToken).ConfigureAwait(false);
            }

            return new OfflineRecoveryResult(
                ComponentRecoveryResult.Merge(wfp, preflight, processResult).Findings);
        }

        var coreResult = await _core.RestoreAsync(
            plan.CoreSwap,
            (record, token) => _runtime.PersistCoreSwapAsync(record, token),
            cancellationToken).ConfigureAwait(false);
        var artifactSet = plan.CoreShimSession is null
            ? plan.ManagedArtifacts
            : plan.ManagedArtifacts.Insert(0, plan.CoreShimSession);
        var artifactResult = await _artifacts.RestoreAsync(
            artifactSet,
            cancellationToken).ConfigureAwait(false);
        var dnsResult = await _dns.RestoreAsync(cancellationToken).ConfigureAwait(false);
        var finalWfp = await _wfp.VerifyAbsentAsync(
            plan.RecordedWfpFilterIds,
            cancellationToken).ConfigureAwait(false);
        var combined = ComponentRecoveryResult.Merge(
            wfp,
            preflight,
            processResult,
            coreResult,
            artifactResult,
            dnsResult,
            finalWfp);

        if (plan.JournalPresent)
        {
            if (combined.HasFailure || combined.HasConflict)
            {
                await _runtime.MarkConflictAsync(
                    FirstConflictCode(combined.Findings),
                    cancellationToken).ConfigureAwait(false);
            }
            else
            {
                await _runtime.MarkRestoredAndDeleteAsync(cancellationToken)
                    .ConfigureAwait(false);
            }
        }

        return new OfflineRecoveryResult(combined.Findings);
    }

    private static string FirstConflictCode(
        ImmutableArray<MaintenanceFinding> findings)
    {
        return findings.FirstOrDefault(static finding => finding.Severity is
                MaintenanceFindingSeverity.Conflict
                or MaintenanceFindingSeverity.Failure)?.Code
            ?? "maintenance.restore-incomplete";
    }
}
