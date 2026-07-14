using DuskFlowFence.Recovery;
using DuskFlowFence.Recovery.Windows;

namespace DuskFlowFence.Maintenance;

internal sealed class WindowsMaintenanceComposition : IAsyncDisposable
{
    private readonly AtomicRecoveryJournalStore _recoveryStore;
    private readonly AtomicDnsTransactionCheckpointStore _dnsStore;

    private WindowsMaintenanceComposition(
        IAdministratorProbe administrator,
        MaintenanceOrchestrator orchestrator,
        AtomicRecoveryJournalStore recoveryStore,
        AtomicDnsTransactionCheckpointStore dnsStore)
    {
        Administrator = administrator;
        Orchestrator = orchestrator;
        _recoveryStore = recoveryStore;
        _dnsStore = dnsStore;
    }

    internal IAdministratorProbe Administrator { get; }

    internal MaintenanceOrchestrator Orchestrator { get; }

    internal static WindowsMaintenanceComposition Create(
        TimeSpan? serviceStopTimeout = null)
    {
        var paths = DuskFlowFenceProgramDataPaths.CreateDefault();
        var security = new WindowsProgramDataFileSecurity();
        var recoveryStore = new AtomicRecoveryJournalStore(
            paths.RecoveryJournalPath,
            security);
        var dnsStore = new AtomicDnsTransactionCheckpointStore(
            paths.DnsCheckpointPath,
            security,
            security);
        var runtime = new WindowsOfflineRuntimeCheckpointStore(
            recoveryStore,
            security,
            paths.RecoveryJournalPath);
        var wfp = new WindowsWfpOwnedObjectInspector();
        var offline = new OfflineRecoveryExecutor(
            runtime,
            wfp,
            new RecordedProcessCleaner(
                AppContext.BaseDirectory,
                new WindowsRecordedProcessPlatform()),
            new WindowsCoreSwapRestorer(),
            new ManagedArtifactCleaner(
                paths.RootDirectory,
                new WindowsManagedFilePlatform()),
            new WindowsDnsCheckpointRestorer(dnsStore));
        var inspector = new WindowsMaintenanceStateInspector(
            recoveryStore,
            dnsStore,
            security,
            paths);
        var orchestrator = new MaintenanceOrchestrator(
            new WindowsMaintenanceServiceController(),
            inspector,
            offline,
            serviceStopTimeout);
        return new WindowsMaintenanceComposition(
            new WindowsAdministratorProbe(),
            orchestrator,
            recoveryStore,
            dnsStore);
    }

    public async ValueTask DisposeAsync()
    {
        await _dnsStore.DisposeAsync().ConfigureAwait(false);
        await _recoveryStore.DisposeAsync().ConfigureAwait(false);
    }
}
