using System.Reflection;
using System.Security.Cryptography;
using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;
using DuskFlowFence.Network.Abstractions;
using DuskFlowFence.Network.Abstractions.Dns;
using DuskFlowFence.Network.Windows;
using DuskFlowFence.Network.Windows.Dns;
using DuskFlowFence.Network.Windows.Security;
using DuskFlowFence.Recovery;
using DuskFlowFence.Recovery.Windows;
using DuskFlowFence.Service;
using DuskFlowFence.Service.Coordination;
using DuskFlowFence.Service.Observation;
using DuskFlowFence.Service.Runtime;
using DuskFlowFence.V2rayN.Abstractions;
using DuskFlowFence.V2rayN.V7;

if (!OperatingSystem.IsWindows())
{
    throw new PlatformNotSupportedException(
        "DuskFlowFence Service requires Windows 11 x64.");
}

using var instanceMutex = new Mutex(
    initiallyOwned: true,
    name: @"Global\DuskFlowFence.Service.v1",
    createdNew: out var ownsInstance);
if (!ownsInstance)
{
    throw new InvalidOperationException(
        "Another DuskFlowFence Service reconciler already owns the global lock.");
}

var paths = DuskFlowFenceProgramDataPaths.CreateDefault();
var fileSecurity = new WindowsProgramDataFileSecurity();
var settingsStore = new AtomicSettingsStore(paths.SettingsPath);
var secretStore = new WindowsProtectedSecretStore(
    paths.FingerprintKeyPath,
    fileSecurity);

var baseDirectory = Path.GetFullPath(AppContext.BaseDirectory);
var processPath = Environment.ProcessPath
    ?? throw new InvalidOperationException(
        "The Windows service executable path is unavailable.");
// This derives identities only and deliberately performs no filesystem reads.
// The same identities are available to durable recovery even if the explicit
// post-recovery component preflight will later report a missing binary.
var componentLayout = ServiceComponentLayout.Create(processPath, baseDirectory);
NetworkFingerprintFactory? fingerprintFactory = null;

// Recovery must not depend on appsettings.json, user secrets, environment
// variables, or command-line configuration. A malformed optional host config
// must never prevent the service from restoring a durable network journal.
var builder = ServiceHostBootstrap.CreateEmpty(baseDirectory);
builder.Logging.SetMinimumLevel(LogLevel.Information);
builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "DuskFlowFence";
});
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton(paths);
builder.Services.AddSingleton(componentLayout.ProtectionExecutables);
builder.Services.AddSingleton(fileSecurity);
builder.Services.AddSingleton<IJournalFileProtector>(fileSecurity);
builder.Services.AddSingleton<IProtectedFileAccessValidator>(fileSecurity);
builder.Services.AddSingleton<IServiceStateDirectorySecurity,
    WindowsServiceStateDirectorySecurity>();
builder.Services.AddSingleton(serviceProvider =>
    new AtomicServiceReadinessMarkerStore(
        paths.ServiceReadinessPath,
        serviceProvider.GetRequiredService<IJournalFileProtector>(),
        serviceProvider.GetRequiredService<IProtectedFileAccessValidator>()));
builder.Services.AddSingleton(settingsStore);
builder.Services.AddSingleton(secretStore);
builder.Services.AddSingleton(_ => fingerprintFactory
    ?? throw new InvalidOperationException(
        "The network fingerprint secret was not initialized by service bootstrap."));
builder.Services.AddSingleton<IServiceSettings, ServiceSettingsManager>();
builder.Services.AddSingleton<INetworkMemoryLookup, SettingsNetworkMemoryLookup>();
builder.Services.AddSingleton<NetworkFactMapper>();
builder.Services.AddSingleton<INetworkInventory, WindowsNetworkInventory>();
builder.Services.AddSingleton<IInterfaceProbe, WindowsInterfaceProbe>();
builder.Services.AddSingleton<INetworkHealthMonitor, SettingsAwareNetworkHealthMonitor>();
builder.Services.AddSingleton<RuntimeStateStore>();
builder.Services.AddSingleton<IV2rayNRuntimeInspector, WindowsV2rayNRuntimeInspector>();
builder.Services.AddSingleton<IProxyNodeHealthProbe, WindowsProxyNodeHealthProbe>();
builder.Services.AddSingleton<IProtectionFactsSource, WindowsProtectionFactsSource>();
builder.Services.AddSingleton<INetworkChangeMonitor, WindowsNetworkChangeMonitor>();
builder.Services.AddSingleton<IV2rayNChangeMonitor>(serviceProvider =>
    new V2rayNChangeMonitor(
        serviceProvider.GetRequiredService<TimeProvider>(),
        TimeSpan.FromSeconds(2)));
builder.Services.AddSingleton<IServicePowerEventMonitor, WindowsServicePowerEventMonitor>();

builder.Services.AddSingleton<IRecoveryJournalStore>(_ =>
    new AtomicRecoveryJournalStore(paths.RecoveryJournalPath, fileSecurity));
builder.Services.AddSingleton<IDnsTransactionCheckpointStore>(_ =>
    new AtomicDnsTransactionCheckpointStore(
        paths.DnsCheckpointPath,
        fileSecurity,
        fileSecurity));
builder.Services.AddSingleton<IDnsSettingsPlatform, WindowsDnsSettingsPlatform>();
builder.Services.AddSingleton(serviceProvider =>
    new DnsSettingsTransactionCoordinator(
        serviceProvider.GetRequiredService<IDnsSettingsPlatform>(),
        serviceProvider.GetRequiredService<IDnsTransactionCheckpointStore>()));
builder.Services.AddSingleton<IWfpPolicySessionFactory, WindowsWfpPolicySessionFactory>();
builder.Services.AddSingleton<WfpPolicyPlanFactory>();
builder.Services.AddSingleton<IInteractiveUserSessionResolver,
    WindowsInteractiveUserSessionResolver>();
builder.Services.AddSingleton(serviceProvider =>
    new RuntimeConfigurationFactory(
        paths.SessionDirectory,
        serviceProvider.GetRequiredService<IInteractiveUserSessionResolver>()));
builder.Services.AddSingleton<IChildProcessSupervisor,
    WindowsRestrictedChildProcessSupervisor>();
builder.Services.AddSingleton<IV2rayNConfigAdapter, V2rayNV7ConfigAdapter>();
builder.Services.AddSingleton<IV2rayNCoreSupervisor, WindowsV2rayNCoreSupervisor>();
builder.Services.AddSingleton<WindowsProtectionActionExecutor>();
builder.Services.AddSingleton<IProtectionActionExecutor>(serviceProvider =>
    serviceProvider.GetRequiredService<WindowsProtectionActionExecutor>());
builder.Services.AddSingleton<IRuntimeWfpEvidenceProvider>(serviceProvider =>
    serviceProvider.GetRequiredService<WindowsProtectionActionExecutor>());

builder.Services.AddSingleton<IFormalEvidenceRecorder>(serviceProvider =>
    new WindowsFormalEvidenceRecorder(
        serviceProvider.GetRequiredService<DuskFlowFenceProgramDataPaths>(),
        serviceProvider.GetRequiredService<IJournalFileProtector>(),
        serviceProvider.GetRequiredService<IProtectedFileAccessValidator>(),
        serviceProvider.GetRequiredService<IServiceSettings>(),
        serviceProvider.GetRequiredService<RuntimeStateStore>()));

builder.Services.AddSingleton<ServiceStatusStore>();
builder.Services.AddSingleton<IServiceStatusProvider>(serviceProvider =>
    serviceProvider.GetRequiredService<ServiceStatusStore>());
builder.Services.AddSingleton<IPolicyNotificationSink>(serviceProvider =>
    serviceProvider.GetRequiredService<ServiceStatusStore>());
builder.Services.AddSingleton<ProtectionCoordinator>(serviceProvider =>
    new ProtectionCoordinator(
        serviceProvider.GetRequiredService<IProtectionFactsSource>(),
        serviceProvider.GetRequiredService<IProtectionActionExecutor>(),
        serviceProvider.GetRequiredService<IPolicyNotificationSink>(),
        () =>
        {
            var current = serviceProvider
                .GetRequiredService<IServiceSettings>().Current.Settings;
            return new PolicySettings(
                new InterfaceClassifierOptions(current.CampusSsids),
                TimeSpan.FromSeconds(current.PromptCooldownSeconds));
        }));
builder.Services.AddSingleton<IProtectionSessionController>(serviceProvider =>
    serviceProvider.GetRequiredService<ProtectionCoordinator>());

builder.Services.AddSingleton(serviceProvider => new ServiceLeaseManager(
    serviceProvider.GetRequiredService<TimeProvider>(),
    IpcLeasePolicy.ServiceLeaseTimeout));
builder.Services.AddSingleton<RuntimeLeakSelfTestRunner>();
builder.Services.AddSingleton<ILeakSelfTestRunner>(serviceProvider =>
    serviceProvider.GetRequiredService<RuntimeLeakSelfTestRunner>());
builder.Services.AddSingleton<IFormalLeakSelfTestRunner>(serviceProvider =>
    serviceProvider.GetRequiredService<RuntimeLeakSelfTestRunner>());
builder.Services.AddSingleton<FormalEvidenceCommandMonitor>();
builder.Services.AddSingleton<IServiceIpcDispatcher, ServiceIpcDispatcher>();
builder.Services.AddSingleton(serviceProvider => new ServiceIpcConnection(
    serviceProvider.GetRequiredService<ServiceLeaseManager>(),
    serviceProvider.GetRequiredService<IServiceIpcDispatcher>(),
    serviceProvider.GetRequiredService<TimeProvider>(),
    Assembly.GetExecutingAssembly().GetName().Version?.ToString() ?? "0.0.0",
    IpcLeasePolicy.HeartbeatInterval));
builder.Services.AddSingleton<IClientApplicationIdentityVerifier>(_ =>
    File.Exists(componentLayout.TrustedAppPath)
        ? new WindowsClientApplicationIdentityVerifier(componentLayout.TrustedAppPath)
        : new FailClosedClientApplicationIdentityVerifier(
            "ipc.app.trusted-image-missing"));
builder.Services.AddSingleton<IServiceReadinessPublisher,
    WindowsServiceReadinessPublisher>();
builder.Services.AddSingleton<WindowsServiceIpcHost>();
builder.Services.AddSingleton(serviceProvider => new UiLeaseRecoveryMonitor(
    serviceProvider.GetRequiredService<ServiceLeaseManager>(),
    serviceProvider.GetRequiredService<IProtectionSessionController>(),
    serviceProvider.GetRequiredService<TimeProvider>(),
    TimeSpan.FromMilliseconds(500),
    serviceProvider.GetRequiredService<IFormalEvidenceRecorder>()));
builder.Services.AddHostedService<Worker>();

var host = builder.Build();
await WorkerStartupSequence.RunAsync(
    host.Services.GetRequiredService<IProtectionActionExecutor>(),
    cancellationToken =>
    {
        cancellationToken.ThrowIfCancellationRequested();
        host.Services.GetRequiredService<IServiceReadinessPublisher>()
            .PrepareForStartup();
        componentLayout.ValidateRuntimeComponents();
        return ValueTask.CompletedTask;
    },
    async cancellationToken =>
    {
        var fingerprintKey = await secretStore.GetOrCreateAsync(
            32,
            cancellationToken).ConfigureAwait(false);
        try
        {
            fingerprintFactory = new NetworkFingerprintFactory(fingerprintKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(fingerprintKey);
        }
    },
    host.Services.GetRequiredService<IServiceSettings>(),
    async cancellationToken =>
    {
        host.Services.GetRequiredService<IFormalEvidenceRecorder>()
            .RecordServiceStarted();
        await host.RunAsync(cancellationToken).ConfigureAwait(false);
    },
    CancellationToken.None).ConfigureAwait(false);
