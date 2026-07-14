using DuskFlowFence.Network.Windows.Wfp;

namespace DuskFlowFence.Maintenance;

internal sealed class WindowsWfpOwnedObjectInspector : IOwnedWfpObjectInspector
{
    public ValueTask<ComponentRecoveryResult> VerifyAbsentAsync(
        IReadOnlyCollection<ulong> recordedFilterIds,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(recordedFilterIds);
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            var inspection = WindowsWfpFilterInspector.InspectOwnedObjects();
            if (inspection.IsClean)
            {
                return ValueTask.FromResult(ComponentRecoveryResult.Clean);
            }

            var ids = inspection.FilterIds.Count == 0
                ? "无过滤器 ID"
                : string.Join(", ", inspection.FilterIds);
            return ValueTask.FromResult(new ComponentRecoveryResult(
            [
                new MaintenanceFinding(
                    "wfp.owned-objects-present",
                    MaintenanceFindingSeverity.Conflict,
                    $"仍存在 DuskFlowFence WFP 对象（provider={inspection.ProviderPresent}, "
                    + $"sublayer={inspection.SubLayerPresent}, filters={ids}）；拒绝读取 DNS checkpoint。"),
            ]));
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            return ValueTask.FromResult(new ComponentRecoveryResult(
            [
                new MaintenanceFinding(
                    "wfp.inspection-failed",
                    MaintenanceFindingSeverity.Failure,
                    $"无法证明 DuskFlowFence WFP 动态对象已消失：{exception.Message}"),
            ]));
        }
    }
}
