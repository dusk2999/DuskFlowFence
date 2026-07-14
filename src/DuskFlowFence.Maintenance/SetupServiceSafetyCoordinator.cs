namespace DuskFlowFence.Maintenance;

internal sealed class SetupServiceSafetyCoordinator
{
    private readonly MaintenanceOrchestrator _orchestrator;

    internal SetupServiceSafetyCoordinator(MaintenanceOrchestrator orchestrator)
    {
        _orchestrator = orchestrator
            ?? throw new ArgumentNullException(nameof(orchestrator));
    }

    internal async ValueTask<MaintenanceReport> StopRestoreAndVerifyCleanAsync(
        CancellationToken cancellationToken = default)
    {
        var (exitCode, report) = await _orchestrator.ExecuteAsync(
            MaintenanceCommandKind.Restore,
            cancellationToken).ConfigureAwait(false);
        if (exitCode != MaintenanceExitCodes.Success
            || !report.Service.IsStopped
            || !report.IsClean)
        {
            var conflicts = string.Join(
                ", ",
                report.Findings
                    .Where(static finding => finding.Severity is
                        MaintenanceFindingSeverity.Conflict
                        or MaintenanceFindingSeverity.Failure
                        or MaintenanceFindingSeverity.Residue)
                    .Select(static finding => finding.Code));
            throw new InvalidOperationException(
                "The service stopped, but DuskFlowFence recovery did not verify clean"
                + (conflicts.Length == 0 ? "." : $": {conflicts}."));
        }

        return report;
    }
}
