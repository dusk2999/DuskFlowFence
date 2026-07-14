using DuskFlowFence.Network.Abstractions.Dns;
using DuskFlowFence.Network.Windows.Dns;
using DuskFlowFence.Recovery.Windows;

namespace DuskFlowFence.Maintenance;

internal sealed class WindowsDnsCheckpointRestorer : IDnsCheckpointRestorer
{
    private readonly IDnsTransactionCheckpointStore _store;
    private readonly IDnsSettingsPlatform _platform;

    internal WindowsDnsCheckpointRestorer(IDnsTransactionCheckpointStore store)
        : this(store, new WindowsDnsSettingsPlatform())
    {
    }

    internal WindowsDnsCheckpointRestorer(
        IDnsTransactionCheckpointStore store,
        IDnsSettingsPlatform platform)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
    }

    public async ValueTask<ComponentRecoveryResult> RestoreAsync(
        CancellationToken cancellationToken = default)
    {
        DnsTransactionCheckpoint? checkpoint;
        try
        {
            // Load performs strict schema, size, reparse-point and ACL validation.
            checkpoint = await _store.LoadAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            return Failure(
                "dns.checkpoint-invalid",
                $"DNS checkpoint 无法通过严格校验：{exception.Message}");
        }

        if (checkpoint is null)
        {
            return ComponentRecoveryResult.Clean;
        }

        try
        {
            var coordinator = new DnsSettingsTransactionCoordinator(
                _platform,
                _store);
            var restored = await coordinator.RestoreAsync(
                checkpoint,
                cancellationToken).ConfigureAwait(false);
            if (restored.Phase == DnsTransactionPhase.Conflict)
            {
                return Conflict(
                    "dns.external-modification",
                    "DNS 当前状态与 baseline/applied 均不匹配；已保留 checkpoint，未覆盖外部修改。");
            }

            if (restored.Phase != DnsTransactionPhase.Restored)
            {
                return Failure(
                    "dns.restore-incomplete",
                    $"DNS 恢复停留在 {restored.Phase}，checkpoint 已保留。");
            }

            // The store independently reloads and verifies transaction id,
            // revision and Restored before it permits deletion.
            await _store.DeleteRestoredAsync(
                restored.TransactionId,
                restored.Revision,
                CancellationToken.None).ConfigureAwait(false);
            return new ComponentRecoveryResult(
            [
                new MaintenanceFinding(
                    "dns.restored",
                    MaintenanceFindingSeverity.Information,
                    "IPv4/IPv6 DNS 已恢复并验证，Restored checkpoint 已删除。"),
            ]);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            return Failure(
                "dns.restore-failed",
                $"DNS 离线恢复失败，checkpoint 已保留：{exception.Message}");
        }
    }

    private static ComponentRecoveryResult Conflict(string code, string message) => new(
    [
        new MaintenanceFinding(
            code,
            MaintenanceFindingSeverity.Conflict,
            message),
    ]);

    private static ComponentRecoveryResult Failure(string code, string message) => new(
    [
        new MaintenanceFinding(
            code,
            MaintenanceFindingSeverity.Failure,
            message),
    ]);
}
