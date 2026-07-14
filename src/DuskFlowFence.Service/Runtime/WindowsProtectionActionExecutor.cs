using System.Collections.Immutable;
using System.Diagnostics;
using System.Runtime.Versioning;
using DuskFlowFence.Domain;
using DuskFlowFence.Network.Abstractions.Dns;
using DuskFlowFence.Network.Abstractions.Wfp;
using DuskFlowFence.Network.Windows.Wfp;
using DuskFlowFence.Recovery;
using DuskFlowFence.Recovery.Windows;
using DuskFlowFence.Service.Coordination;
using DuskFlowFence.V2rayN.Abstractions.Supervision;
using DuskFlowFence.V2rayN.V7.Supervision;

namespace DuskFlowFence.Service.Runtime;

public interface IWfpPolicySessionFactory
{
    IWfpPolicySession Open();
}

public sealed record RuntimeWfpEvidence(
    long? Generation,
    ImmutableArray<ulong> FilterIds,
    IReadOnlyList<WfpCompiledRule> Rules);

public interface IRuntimeWfpEvidenceProvider
{
    RuntimeWfpEvidence CaptureWfpEvidence();
}

[SupportedOSPlatform("windows")]
public sealed class WindowsWfpPolicySessionFactory : IWfpPolicySessionFactory
{
    public IWfpPolicySession Open() => WindowsWfpPolicySession.Open();
}

public sealed partial class WindowsProtectionActionExecutor :
    IProtectionActionExecutor,
    IRuntimeWfpEvidenceProvider,
    IAsyncDisposable
{
    private readonly IRecoveryJournalStore _journalStore;
    private readonly IDnsTransactionCheckpointStore _dnsCheckpointStore;
    private readonly DnsSettingsTransactionCoordinator _dnsTransaction;
    private readonly IWfpPolicySessionFactory _wfpFactory;
    private readonly WfpPolicyPlanFactory _wfpPlans;
    private readonly RuntimeConfigurationFactory _configurationFactory;
    private readonly IChildProcessSupervisor _children;
    private readonly IV2rayNCoreSupervisor _coreSupervisor;
    private readonly IV2rayNRuntimeInspector _v2rayNInspector;
    private readonly IProxyNodeHealthProbe _nodeHealthProbe;
    private readonly RuntimeStateStore _runtimeState;
    private readonly IServiceSettings _settings;
    private readonly ProtectionExecutablePaths _executables;
    private readonly ILogger<WindowsProtectionActionExecutor> _logger;
    private readonly SemaphoreSlim _journalGate = new(1, 1);
    private readonly object _wfpEvidenceGate = new();
    private IWfpPolicySession? _wfpSession;
    private RecoveryJournal? _journal;
    private RuntimeConfigurationPlan? _configuration;
    private SessionConfigurationReceipt? _relayConfigurationReceipt;
    private SessionConfigurationReceipt? _dnsConfigurationReceipt;
    private bool _disposed;
    private WfpCompiledRuleSet? _activeWfpRuleSet;

    public WindowsProtectionActionExecutor(
        IRecoveryJournalStore journalStore,
        IDnsTransactionCheckpointStore dnsCheckpointStore,
        DnsSettingsTransactionCoordinator dnsTransaction,
        IWfpPolicySessionFactory wfpFactory,
        WfpPolicyPlanFactory wfpPlans,
        RuntimeConfigurationFactory configurationFactory,
        IChildProcessSupervisor children,
        IV2rayNCoreSupervisor coreSupervisor,
        IV2rayNRuntimeInspector v2rayNInspector,
        IProxyNodeHealthProbe nodeHealthProbe,
        RuntimeStateStore runtimeState,
        IServiceSettings settings,
        ProtectionExecutablePaths executables,
        ILogger<WindowsProtectionActionExecutor> logger)
    {
        _journalStore = journalStore ?? throw new ArgumentNullException(nameof(journalStore));
        _dnsCheckpointStore = dnsCheckpointStore
            ?? throw new ArgumentNullException(nameof(dnsCheckpointStore));
        _dnsTransaction = dnsTransaction
            ?? throw new ArgumentNullException(nameof(dnsTransaction));
        _wfpFactory = wfpFactory ?? throw new ArgumentNullException(nameof(wfpFactory));
        _wfpPlans = wfpPlans ?? throw new ArgumentNullException(nameof(wfpPlans));
        _configurationFactory = configurationFactory
            ?? throw new ArgumentNullException(nameof(configurationFactory));
        _children = children ?? throw new ArgumentNullException(nameof(children));
        _coreSupervisor = coreSupervisor
            ?? throw new ArgumentNullException(nameof(coreSupervisor));
        _v2rayNInspector = v2rayNInspector
            ?? throw new ArgumentNullException(nameof(v2rayNInspector));
        _nodeHealthProbe = nodeHealthProbe
            ?? throw new ArgumentNullException(nameof(nodeHealthProbe));
        _runtimeState = runtimeState
            ?? throw new ArgumentNullException(nameof(runtimeState));
        _settings = settings ?? throw new ArgumentNullException(nameof(settings));
        _executables = executables ?? throw new ArgumentNullException(nameof(executables));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public ValueTask RecoverUnfinishedSessionAsync(
        CancellationToken cancellationToken) =>
        RecoverUnfinishedSessionAsync(commitGuard: null, cancellationToken);

    private async ValueTask RecoverUnfinishedSessionAsync(
        WfpTransactionCommitGuard? commitGuard,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _journal = await _journalStore.LoadAsync(cancellationToken).ConfigureAwait(false);
        var dns = await _dnsCheckpointStore.LoadAsync(cancellationToken)
            .ConfigureAwait(false);
        if (_journal is null && dns is null)
        {
            _runtimeState.SetRecovery(RecoveryStatus.Completed);
            return;
        }

        _runtimeState.SetRecovery(RecoveryStatus.InProgress);
        try
        {
            await InstallRecoveryGuardAsync(commitGuard, cancellationToken)
                .ConfigureAwait(false);
            if (dns is not null)
            {
                var restored = await _dnsTransaction.RestoreAsync(dns, cancellationToken)
                    .ConfigureAwait(false);
                if (restored.Phase != DnsTransactionPhase.Restored)
                {
                    await RecordRecoveryConflictAsync(
                        "recovery.dns-three-way-conflict",
                        cancellationToken).ConfigureAwait(false);
                    _runtimeState.SetRecovery(
                        RecoveryStatus.Failed,
                        "recovery.dns-three-way-conflict");
                    return;
                }

                await _dnsCheckpointStore.DeleteRestoredAsync(
                    restored.TransactionId,
                    restored.Revision,
                    cancellationToken).ConfigureAwait(false);
            }

            if (_journal is not null)
            {
                await EnsureJournalRecoveringAsync(cancellationToken).ConfigureAwait(false);
                var coreResult = await _coreSupervisor.RestoreAsync(
                    _journal.Applied,
                    PersistCoreRecordAsync,
                    cancellationToken).ConfigureAwait(false);
                if (!coreResult.Restored)
                {
                    await RecordRecoveryConflictAsync(
                        coreResult.ReasonCode,
                        cancellationToken).ConfigureAwait(false);
                    _runtimeState.SetRecovery(
                        RecoveryStatus.Failed,
                        coreResult.ReasonCode);
                    return;
                }
            }

            await _children.StopAllAsync(cancellationToken).ConfigureAwait(false);
            if (_journal is not null
                && !await RestoreManagedArtifactsAsync(
                    _journal.Applied.ManagedArtifacts,
                    cancellationToken).ConfigureAwait(false))
            {
                await RecordRecoveryConflictAsync(
                    "recovery.managed-artifact-conflict",
                    cancellationToken).ConfigureAwait(false);
                _runtimeState.SetRecovery(
                    RecoveryStatus.Failed,
                    "recovery.managed-artifact-conflict");
                return;
            }

            RemoveWfpGuards(commitGuard);
            var ownedWfp = WindowsWfpFilterInspector.InspectOwnedObjects();
            if (!ownedWfp.IsClean)
            {
                await RecordRecoveryConflictAsync(
                    "recovery.wfp-owned-objects-remain",
                    cancellationToken).ConfigureAwait(false);
                _runtimeState.SetRecovery(
                    RecoveryStatus.Failed,
                    "recovery.wfp-owned-objects-remain");
                return;
            }

            if (_journal is not null)
            {
                _journal = await _journalStore.AppendEventAsync(
                    _journal.TransactionId,
                    _journal.Revision,
                    RecoveryEventKind.StageChanged,
                    RecoveryStage.Restored,
                    "recovery-verified-complete",
                    _journal.Applied with { WfpFilterIds = [] },
                    cancellationToken).ConfigureAwait(false);
                await _journalStore.DeleteRestoredAsync(
                    _journal.TransactionId,
                    _journal.Revision,
                    cancellationToken).ConfigureAwait(false);
                _journal = null;
            }

            _configuration = null;
            _relayConfigurationReceipt = null;
            _dnsConfigurationReceipt = null;
            _runtimeState.SetRecovery(RecoveryStatus.Completed);
        }
        catch (Exception exception) when (
            exception is not OperationCanceledException
            && exception is not WfpTransactionCommitRejectedException
            && exception is not OutOfMemoryException
            && exception is not StackOverflowException)
        {
            _runtimeState.SetRecovery(
                RecoveryStatus.Failed,
                "recovery.unhandled-failure");
            LogRecoveryFailure(_logger, exception);
            throw;
        }
    }

    public RuntimeWfpEvidence CaptureWfpEvidence()
    {
        lock (_wfpEvidenceGate)
        {
            return new RuntimeWfpEvidence(
                _wfpSession?.ActiveGeneration,
                _wfpSession?.ActiveFilterIds.ToImmutableArray() ?? [],
                _activeWfpRuleSet?.Rules.ToArray() ?? []);
        }
    }

    public async ValueTask ExecuteAsync(
        PolicySnapshot snapshot,
        PolicyAction action,
        WfpTransactionCommitGuard commitGuard,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(action);
        ArgumentNullException.ThrowIfNull(commitGuard);
        switch (action.Kind)
        {
            case PolicyActionKind.KeepBaseline:
                return;
            case PolicyActionKind.TightenSensitiveTraffic:
                await TightenAsync(snapshot, commitGuard, cancellationToken)
                    .ConfigureAwait(false);
                return;
            case PolicyActionKind.TerminateDisallowedManagedConnections:
                await TerminateManagedConnectionsAsync(cancellationToken)
                    .ConfigureAwait(false);
                return;
            case PolicyActionKind.ConfigureTrafficMatrix:
                ConfigureTrafficMatrix(snapshot);
                return;
            case PolicyActionKind.ConfigureDirectRelay:
                await ConfigureRelayAsync(snapshot, cancellationToken)
                    .ConfigureAwait(false);
                return;
            case PolicyActionKind.ConfigureDnsBroker:
                await ConfigureDnsBrokerAsync(snapshot, cancellationToken)
                    .ConfigureAwait(false);
                return;
            case PolicyActionKind.ConfigureV2rayN:
                await ConfigureV2rayNAndDnsAsync(
                    snapshot,
                    commitGuard,
                    cancellationToken)
                    .ConfigureAwait(false);
                return;
            case PolicyActionKind.VerifyBoundEgress:
                await VerifyAsync(snapshot, cancellationToken).ConfigureAwait(false);
                return;
            case PolicyActionKind.RelaxVerifiedPaths:
            case PolicyActionKind.RelaxCampusOverridePaths:
                await RelaxAsync(snapshot, commitGuard, cancellationToken)
                    .ConfigureAwait(false);
                return;
            case PolicyActionKind.BeginRecovery:
                _runtimeState.SetRecovery(RecoveryStatus.Required);
                return;
            case PolicyActionKind.RestoreBaseline:
                await RecoverUnfinishedSessionAsync(commitGuard, cancellationToken)
                    .ConfigureAwait(false);
                return;
            case PolicyActionKind.RemoveSessionGuards:
                RemoveWfpGuards(commitGuard);
                return;
            case PolicyActionKind.RevokeCampusOverride:
                _runtimeState.InvalidateSafety();
                return;
            default:
                throw new ProtectionCoordinatorException(
                    "runtime.action-unsupported",
                    $"The runtime action {action.Kind} is not implemented.");
        }
    }

    public async ValueTask EmergencyTightenAsync(
        long generation,
        string reasonCode,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(reasonCode);
        _runtimeState.InvalidateSafety();
        var observation = _runtimeState.Observation;
        if (observation is null)
        {
            throw new ProtectionCoordinatorException(
                "runtime.emergency-observation-unavailable",
                "An emergency guard cannot be compiled without the latest observation.");
        }

        _wfpSession ??= _wfpFactory.Open();
        var guard = _wfpPlans.CompileRecoveryGuard(
            generation,
            _settings.Current.Settings,
            EmergencyProtectedCorePathSet.Create(
                observation,
                _journal?.Applied.CoreBinarySwap));
        ReplaceWfpRuleSet(guard);
        await PersistWfpIdsAsync(cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask EmergencyStopManagedTrafficAsync(
        string reasonCode,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(reasonCode);
        cancellationToken.ThrowIfCancellationRequested();
        _runtimeState.InvalidateSafety();

        var corePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        AddAbsolutePath(
            corePaths,
            _runtimeState.Observation?.V2rayN.CoreExecutablePath);
        AddAbsolutePath(corePaths, _executables.CoreShim);
        if (_journal?.Applied.CoreBinarySwap is { } coreSwap)
        {
            AddAbsolutePath(corePaths, coreSwap.CorePath);
            AddAbsolutePath(corePaths, coreSwap.BackupPath);
        }

        await StopManagedTrafficComponentsAsync(
            token => _coreSupervisor.EmergencyStopAsync(corePaths.ToArray(), token),
            _children.StopAllAsync,
            cancellationToken).ConfigureAwait(false);
    }

    internal static async ValueTask StopManagedTrafficComponentsAsync(
        Func<CancellationToken, ValueTask> stopCore,
        Func<CancellationToken, ValueTask> stopHelpers,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stopCore);
        ArgumentNullException.ThrowIfNull(stopHelpers);
        var failures = new List<Exception>();
        foreach (var stop in new[] { stopCore, stopHelpers })
        {
            try
            {
                await stop(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (
                exception is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested)
            {
                failures.Add(exception);
            }
        }

        if (failures.Count != 0)
        {
            throw new ProtectionCoordinatorException(
                "runtime.emergency-managed-stop-incomplete",
                "Emergency WFP installation failed and one or more managed traffic processes could not be confirmed stopped.",
                new AggregateException(failures));
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            await RecoverUnfinishedSessionAsync(timeout.Token).ConfigureAwait(false);
        }
        finally
        {
            _disposed = true;
            RemoveWfpGuards();
            await _coreSupervisor.DisposeAsync().ConfigureAwait(false);
            _children.Dispose();
            _journalGate.Dispose();
        }
    }

    private async ValueTask TightenAsync(
        PolicySnapshot snapshot,
        WfpTransactionCommitGuard commitGuard,
        CancellationToken cancellationToken)
    {
        var observation = RequireObservation(snapshot);
        var validation = _settings.Validate(
            _settings.Current.Settings,
            requireProtectionReady: true);
        if (!validation.IsValid)
        {
            throw new ProtectionCoordinatorException(
                "runtime.settings-not-protection-ready",
                "Protection-ready settings validation failed.");
        }

        _journal ??= await _journalStore.LoadAsync(cancellationToken)
            .ConfigureAwait(false);
        if (_journal is null)
        {
            var v2rayN = observation.V2rayN;
            var baseline = new ProtectionBaseline(
                [],
                [],
                new V2rayNRuntimeBaseline(
                    v2rayN.ExecutablePath
                        ?? throw new ProtectionCoordinatorException(
                            "runtime.v2rayn-path-missing",
                            "The v2rayN executable path was not captured."),
                    v2rayN.FileVersion
                        ?? throw new ProtectionCoordinatorException(
                            "runtime.v2rayn-version-missing",
                            "The v2rayN version was not captured."),
                    v2rayN.CoreKind
                        ?? throw new ProtectionCoordinatorException(
                            "runtime.core-kind-missing",
                            "The v2rayN core type was not captured."),
                    string.Empty,
                    string.Empty)
                {
                    GeneratedConfigurationCaptured = false,
                });
            _journal = RecoveryJournal.Create(baseline);
            await _journalStore.CreateAsync(_journal, cancellationToken)
                .ConfigureAwait(false);
        }

        var activeJournal = _journal
            ?? throw new ProtectionCoordinatorException(
                "runtime.recovery-journal-missing",
                "The durable recovery journal disappeared during arming.");

        // A successfully persisted active-session journal means baseline
        // restoration is mandatory before an exit can be acknowledged.  Keep
        // this distinct from startup's Completed state (which only describes
        // the absence or successful recovery of a previous session).
        if (_runtimeState.RecoveryStatus is RecoveryStatus.NotRequired or
            RecoveryStatus.Completed)
        {
            _runtimeState.SetRecovery(RecoveryStatus.Required);
        }

        _wfpSession ??= _wfpFactory.Open();
        ReplaceWfpRuleSet(
            _wfpPlans.CompileArming(
                snapshot,
                _settings.Current.Settings,
                observation,
                activeJournal.Applied.CoreBinarySwap is { } activeCore
                    ? [activeCore.CorePath, activeCore.BackupPath]
                    : null),
            commitGuard);
        if (activeJournal.Stage == RecoveryStage.BaselineCaptured)
        {
            _journal = await _journalStore.AppendEventAsync(
                activeJournal.TransactionId,
                activeJournal.Revision,
                RecoveryEventKind.StageChanged,
                RecoveryStage.ArmingGuardInstalled,
                "arming-guard-installed",
                activeJournal.Applied with
                {
                    WfpFilterIds = _wfpSession.ActiveFilterIds.ToImmutableArray(),
                },
                cancellationToken).ConfigureAwait(false);
        }
        else
        {
            await PersistWfpIdsAsync(cancellationToken).ConfigureAwait(false);
        }

        _runtimeState.InvalidateSafety();
    }

    private async ValueTask TerminateManagedConnectionsAsync(
        CancellationToken cancellationToken)
    {
        await _children.StopAllAsync(cancellationToken).ConfigureAwait(false);
        var corePath = _runtimeState.Observation?.V2rayN.CoreExecutablePath;
        if (corePath is not null)
        {
            TerminateExactProcessPath(corePath);
        }
    }

    private void ConfigureTrafficMatrix(PolicySnapshot snapshot)
    {
        _configuration = _configurationFactory.Create(
            snapshot,
            _settings.Current.Settings);
        if (_configuration.Generation != snapshot.Generation)
        {
            throw new ProtectionCoordinatorException(
                "runtime.configuration-generation-mismatch",
                "The helper configuration generation is stale.");
        }
    }

    private async ValueTask ConfigureRelayAsync(
        PolicySnapshot snapshot,
        CancellationToken cancellationToken)
    {
        var configuration = RequireConfiguration(snapshot.Generation);
        _relayConfigurationReceipt = await WindowsSessionConfigurationWriter.CreateAsync(
            configuration.DirectRelayConfigurationPath,
            configuration.DirectRelay,
            "direct-relay-session-configuration",
            configuration.ChildSid,
            cancellationToken).ConfigureAwait(false);
        await PersistArtifactAsync(
            ToArtifact(_relayConfigurationReceipt),
            cancellationToken).ConfigureAwait(false);
        var interactive = RequireInteractiveSession();
        if (!interactive.UserSid.Equals(configuration.ChildSid))
        {
            throw new ProtectionCoordinatorException(
                "runtime.interactive-user-changed",
                "The interactive user changed before Direct Relay startup.");
        }

        var child = await _children.StartAsync(
            ManagedChildKind.DirectRelay,
            _executables.DirectRelay,
            _relayConfigurationReceipt.Path,
            interactive,
            cancellationToken).ConfigureAwait(false);
        await PersistChildAsync(child, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask ConfigureDnsBrokerAsync(
        PolicySnapshot snapshot,
        CancellationToken cancellationToken)
    {
        var configuration = RequireConfiguration(snapshot.Generation);
        _dnsConfigurationReceipt = await WindowsSessionConfigurationWriter.CreateAsync(
            configuration.DnsBrokerConfigurationPath,
            configuration.DnsBroker,
            "dns-broker-session-configuration",
            configuration.ChildSid,
            cancellationToken).ConfigureAwait(false);
        await PersistArtifactAsync(
            ToArtifact(_dnsConfigurationReceipt),
            cancellationToken).ConfigureAwait(false);
        var interactive = RequireInteractiveSession();
        if (!interactive.UserSid.Equals(configuration.ChildSid))
        {
            throw new ProtectionCoordinatorException(
                "runtime.interactive-user-changed",
                "The interactive user changed before DNS Broker startup.");
        }

        var child = await _children.StartAsync(
            ManagedChildKind.DnsBroker,
            _executables.DnsBroker,
            _dnsConfigurationReceipt.Path,
            interactive,
            cancellationToken).ConfigureAwait(false);
        await PersistChildAsync(child, cancellationToken).ConfigureAwait(false);
        await AdvanceStageAsync(
            RecoveryStage.HelpersStarted,
            "helpers-started",
            cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask ConfigureV2rayNAndDnsAsync(
        PolicySnapshot snapshot,
        WfpTransactionCommitGuard commitGuard,
        CancellationToken cancellationToken)
    {
        var observation = RequireObservation(snapshot);
        var configuration = RequireConfiguration(snapshot.Generation);
        var journal = _journal
            ?? throw new ProtectionCoordinatorException(
                "runtime.recovery-journal-missing",
                "Core supervision cannot start without a durable recovery journal.");
        await _coreSupervisor.ConfigureAsync(
            new CoreSupervisionConfigureRequest(
                snapshot,
                observation,
                configuration,
                _settings.Current.Settings,
                journal.TransactionId,
                _executables.CoreShim,
                Path.GetDirectoryName(configuration.DnsBrokerConfigurationPath)!,
                configuration.ChildSid,
                new ArmingGuardReceipt(
                    snapshot.Generation,
                    _wfpSession?.ActiveGeneration == snapshot.Generation,
                    DateTimeOffset.UtcNow),
                (shim, actual, generation, token) =>
                    ConfirmSupervisedCoreGuardAsync(
                        snapshot,
                        shim,
                        actual,
                        generation,
                        commitGuard,
                        token)),
            PersistCoreRecordAsync,
            PersistCoreSessionAsync,
            PersistArtifactAsync,
            cancellationToken).ConfigureAwait(false);
        await AdvanceStageAsync(
            RecoveryStage.RuntimeConfigurationPatched,
            "core-supervision-installed",
            cancellationToken).ConfigureAwait(false);

        var existingDns = await _dnsCheckpointStore.LoadAsync(cancellationToken)
            .ConfigureAwait(false);
        if (existingDns is null)
        {
            var targets = snapshot.Network.CampusInterfaces
                .Concat(snapshot.Network.SafeMobileInterfaces)
                .Select(static item => item.Id.InterfaceGuid)
                .Distinct()
                .ToArray();
            if (targets.Length == 0)
            {
                throw new ProtectionCoordinatorException(
                    "runtime.dns-targets-empty",
                    "No managed DNS interface was available.");
            }

            existingDns = await _dnsTransaction.ApplyLoopbackAsync(
                targets,
                cancellationToken).ConfigureAwait(false);
        }

        if (existingDns.Phase != DnsTransactionPhase.Applied)
        {
            throw new ProtectionCoordinatorException(
                "runtime.dns-not-applied",
                "The DNS transaction was not durably applied.");
        }

        await AdvanceStageAsync(
            RecoveryStage.DnsApplied,
            "dns-loopback-applied",
            cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask VerifyAsync(
        PolicySnapshot snapshot,
        CancellationToken cancellationToken)
    {
        if (_wfpSession?.ActiveGeneration != snapshot.Generation
            || _children.Children.Count != 2
            || _children.Children.Any(static child => !IsProcessAlive(child.ProcessId)))
        {
            throw new ProtectionCoordinatorException(
                "runtime.component-verification-failed",
                "A managed protection component did not match the current generation.");
        }

        var dns = await _dnsCheckpointStore.LoadAsync(cancellationToken)
            .ConfigureAwait(false);
        if (dns?.Phase != DnsTransactionPhase.Applied
            || !await _coreSupervisor.VerifyApprovedLaunchAsync(
                snapshot.Generation,
                TimeSpan.FromSeconds(20),
                cancellationToken).ConfigureAwait(false))
        {
            throw new ProtectionCoordinatorException(
                "runtime.bound-egress-not-verified",
                "The supervised core or DNS path did not pass generation verification.");
        }

        var verificationTarget = BoundEgressVerificationPolicy.GetTarget(snapshot.State);
        if (verificationTarget == BoundEgressVerificationTarget.StructuralOnly)
        {
            _runtimeState.MarkSafetyVerified(snapshot.Network.RoleSignature);
            return;
        }

        var previousObservation = _runtimeState.Observation
            ?? throw new ProtectionCoordinatorException(
                "runtime.observation-unavailable",
                "The runtime observation disappeared before node verification.");
        var selectedEgressId = verificationTarget switch
        {
            BoundEgressVerificationTarget.SelectedMobile =>
                snapshot.Network.SelectedMobileInterface?.Id.InterfaceGuid,
            BoundEgressVerificationTarget.SelectedCampus =>
                snapshot.Network.SelectedCampusInterface?.Id.InterfaceGuid,
            _ => null,
        };
        var selectedEgress = selectedEgressId is Guid interfaceGuid
            ? previousObservation.Inventory.FindByGuid(interfaceGuid)
            : null;
        if (selectedEgress is null)
        {
            throw new ProtectionCoordinatorException(
                "runtime.selected-egress-unavailable",
                "The required selected egress interface disappeared before node verification.");
        }

        var verifiedV2rayN = await _v2rayNInspector.InspectAsync(
            previousObservation.Inventory,
            cancellationToken).ConfigureAwait(false);
        var nodeProbe = await _nodeHealthProbe.ProbeAsync(
            verifiedV2rayN,
            selectedEgress,
            cancellationToken).ConfigureAwait(false);
        verifiedV2rayN = verifiedV2rayN with
        {
            NodeHealth = nodeProbe.Health,
            ReasonCode = nodeProbe.ReasonCode,
        };
        _runtimeState.SetObservation(previousObservation with
        {
            V2rayN = verifiedV2rayN,
            CapturedAt = DateTimeOffset.UtcNow,
        });
        if (verifiedV2rayN.Status != V2rayNRuntimeStatus.Ready
            || nodeProbe.Health != ProxyNodeHealth.Healthy)
        {
            throw new ProtectionCoordinatorException(
                nodeProbe.ReasonCode,
                "The supervised proxy node did not prove the selected bound egress.");
        }

        _runtimeState.MarkSafetyVerified(snapshot.Network.RoleSignature);
    }

    private async ValueTask<ArmingGuardReceipt> ConfirmSupervisedCoreGuardAsync(
        PolicySnapshot snapshot,
        string shimPath,
        string actualCorePath,
        long generation,
        WfpTransactionCommitGuard commitGuard,
        CancellationToken cancellationToken)
    {
        var observation = _runtimeState.Observation;
        var observedCorePath = observation?.V2rayN.CoreExecutablePath;
        var journalShimPath = _journal?.Applied.CoreBinarySwap?.CorePath;
        var identityMatches = observation is not null
            && (string.Equals(
                    observedCorePath,
                    shimPath,
                    StringComparison.OrdinalIgnoreCase)
                || string.Equals(
                    observedCorePath,
                    actualCorePath,
                    StringComparison.OrdinalIgnoreCase)
                || string.Equals(
                    journalShimPath,
                    shimPath,
                    StringComparison.OrdinalIgnoreCase));
        if (!identityMatches || _wfpSession is null)
        {
            return new ArmingGuardReceipt(
                generation,
                Confirmed: false,
                DateTimeOffset.UtcNow);
        }

        var guardObservation = observation! with
        {
            V2rayN = observation.V2rayN with
            {
                CoreExecutablePath = shimPath,
            },
        };
        ReplaceWfpRuleSet(
            _wfpPlans.CompileArming(
                snapshot,
                _settings.Current.Settings,
                guardObservation,
                [actualCorePath]),
            commitGuard);
        await PersistWfpIdsAsync(cancellationToken).ConfigureAwait(false);
        return new ArmingGuardReceipt(
            generation,
            _wfpSession.ActiveGeneration == generation,
            DateTimeOffset.UtcNow);
    }

    private async ValueTask RelaxAsync(
        PolicySnapshot snapshot,
        WfpTransactionCommitGuard commitGuard,
        CancellationToken cancellationToken)
    {
        var safety = _runtimeState.GetSafetyState(snapshot.Network.RoleSignature);
        if (!safety.Verified)
        {
            throw new ProtectionCoordinatorException(
                "runtime.relax-before-verification",
                "WFP paths cannot be relaxed before bound-egress verification.");
        }

        var observation = RequireObservation(snapshot);
        ReplaceWfpRuleSet(
            _wfpPlans.CompileTarget(
                snapshot,
                _settings.Current.Settings,
                observation,
                _journal?.Applied.CoreBinarySwap is { } core
                    ? [core.BackupPath]
                    : null),
            commitGuard);
        await PersistWfpIdsAsync(cancellationToken).ConfigureAwait(false);
        await AdvanceStageAsync(
            RecoveryStage.Active,
            "protection-active",
            cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask InstallRecoveryGuardAsync(
        WfpTransactionCommitGuard? commitGuard,
        CancellationToken cancellationToken)
    {
        _wfpSession ??= _wfpFactory.Open();
        var generation = Math.Max(
            1,
            _wfpSession.ActiveGeneration.GetValueOrDefault() + 1);
        ReplaceWfpRuleSet(
            DurableRecoveryGuard.Compile(
                _wfpPlans,
                generation,
                _settings.Current.Settings,
                _journal?.Applied.CoreBinarySwap,
                _executables.CoreShim),
            commitGuard);
        await PersistWfpIdsAsync(cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask EnsureJournalRecoveringAsync(
        CancellationToken cancellationToken)
    {
        if (_journal is null || _journal.Stage == RecoveryStage.Recovering)
        {
            return;
        }

        _journal = await _journalStore.AppendEventAsync(
            _journal.TransactionId,
            _journal.Revision,
            RecoveryEventKind.StageChanged,
            RecoveryStage.Recovering,
            "recovery-started",
            _journal.Applied,
            cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask AdvanceStageAsync(
        RecoveryStage target,
        string code,
        CancellationToken cancellationToken)
    {
        await _journalGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_journal is null || _journal.Stage >= target)
            {
                return;
            }

            _journal = await _journalStore.AppendEventAsync(
                _journal.TransactionId,
                _journal.Revision,
                RecoveryEventKind.StageChanged,
                target,
                code,
                _journal.Applied,
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _journalGate.Release();
        }
    }

    private async ValueTask<CoreSwapJournalReceipt> PersistCoreRecordAsync(
        CoreBinarySwapJournalRecord record,
        CancellationToken cancellationToken)
    {
        await _journalGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var journal = _journal
                ?? throw new RecoveryJournalException(
                    "The core swap recovery journal is unavailable.");
            var applied = journal.Applied with
            {
                RequiresV2rayNRegeneration = true,
                CoreBinarySwap = new CoreBinarySwapRecoveryState(
                    record.TransactionId,
                    record.CoreKind.ToString(),
                    record.V2rayNVersion,
                    record.CorePath,
                    record.BackupPath,
                    record.BaselineSha256,
                    record.AppliedSha256,
                    record.Stage.ToString(),
                    record.WrittenAtUtc,
                    record.CurrentSha256),
            };
            _journal = await _journalStore.AppendEventAsync(
                journal.TransactionId,
                journal.Revision,
                RecoveryEventKind.ManagedArtifactCreated,
                journal.Stage,
                "core-swap-record-updated",
                applied,
                cancellationToken).ConfigureAwait(false);
            return new CoreSwapJournalReceipt(
                record.TransactionId,
                record.Stage,
                record.BaselineSha256,
                record.AppliedSha256,
                DurablyPersisted: true);
        }
        finally
        {
            _journalGate.Release();
        }
    }

    private async ValueTask PersistCoreSessionAsync(
        CoreShimSessionFileJournalRecord record,
        CancellationToken cancellationToken)
    {
        await UpdateAppliedAsync(
            applied => applied with
            {
                CoreShimSessionFile = new CoreShimSessionFileRecoveryState(
                    record.Path,
                    record.AppliedSha256,
                    record.Generation)
                {
                    Stage = record.Stage switch
                    {
                        CoreShimSessionFileJournalStage.Prepared =>
                            CoreShimSessionFileRecoveryStage.Prepared,
                        CoreShimSessionFileJournalStage.Applied =>
                            CoreShimSessionFileRecoveryStage.Applied,
                        _ => throw new RecoveryJournalException(
                            "The CoreShim session journal stage is invalid."),
                    },
                    ExpectedSha256 = record.ExpectedSha256,
                },
            },
            RecoveryEventKind.ManagedArtifactCreated,
            record.Stage == CoreShimSessionFileJournalStage.Prepared
                ? "core-session-file-prepared"
                : "core-session-file-applied",
            cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask PersistArtifactAsync(
        ManagedArtifact artifact,
        CancellationToken cancellationToken)
    {
        await UpdateAppliedAsync(
            applied => applied with
            {
                ManagedArtifacts = applied.ManagedArtifacts
                    .Where(item => !string.Equals(
                        item.Path,
                        artifact.Path,
                        StringComparison.OrdinalIgnoreCase))
                    .Append(artifact)
                    .ToImmutableArray(),
            },
            RecoveryEventKind.ManagedArtifactCreated,
            "managed-artifact-created",
            cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask PersistChildAsync(
        ManagedChildProcess child,
        CancellationToken cancellationToken)
    {
        await UpdateAppliedAsync(
            applied => applied with
            {
                ChildProcessIds = applied.ChildProcessIds
                    .Append(child.ProcessId)
                    .Distinct()
                    .ToImmutableArray(),
                ManagedChildProcesses = applied.ManagedChildProcesses
                    .Where(item => item.ProcessId != child.ProcessId)
                    .Append(new ManagedChildProcessRecoveryState(
                        child.ProcessId,
                        child.Kind.ToString(),
                        child.ExecutablePath,
                        child.ExecutableSha256,
                        child.StartedAtUtc))
                    .ToImmutableArray(),
            },
            RecoveryEventKind.ChildProcessStarted,
            "managed-child-started",
            cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask PersistWfpIdsAsync(CancellationToken cancellationToken)
    {
        if (_journal is null || _wfpSession is null)
        {
            return;
        }

        await UpdateAppliedAsync(
            applied => applied with
            {
                WfpFilterIds = _wfpSession.ActiveFilterIds.ToImmutableArray(),
            },
            RecoveryEventKind.RestoreActionCompleted,
            "wfp-filter-set-updated",
            cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask UpdateAppliedAsync(
        Func<AppliedProtectionState, AppliedProtectionState> update,
        RecoveryEventKind eventKind,
        string code,
        CancellationToken cancellationToken)
    {
        await _journalGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var journal = _journal
                ?? throw new RecoveryJournalException(
                    "The recovery journal is unavailable.");
            _journal = await _journalStore.AppendEventAsync(
                journal.TransactionId,
                journal.Revision,
                eventKind,
                journal.Stage,
                code,
                update(journal.Applied),
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _journalGate.Release();
        }
    }

    private async ValueTask RecordRecoveryConflictAsync(
        string code,
        CancellationToken cancellationToken)
    {
        if (_journal is null)
        {
            return;
        }

        _journal = await _journalStore.AppendEventAsync(
            _journal.TransactionId,
            _journal.Revision,
            RecoveryEventKind.RestoreConflictDetected,
            RecoveryStage.Conflict,
            code,
            _journal.Applied,
            cancellationToken).ConfigureAwait(false);
    }

    private static async ValueTask<bool> RestoreManagedArtifactsAsync(
        ImmutableArray<ManagedArtifact> artifacts,
        CancellationToken cancellationToken)
    {
        var restored = true;
        foreach (var artifact in artifacts.Reverse())
        {
            var status = await WindowsSessionConfigurationWriter.RestoreAsync(
                new SessionConfigurationReceipt(
                    artifact.Path,
                    artifact.Sha256,
                    artifact.Purpose),
                cancellationToken).ConfigureAwait(false);
            restored &= status != SessionConfigurationRestoreStatus.ExternalModificationConflict;
        }

        return restored;
    }

    private void RemoveWfpGuards(
        WfpTransactionCommitGuard? commitGuard = null)
    {
        if (_wfpSession is null)
        {
            return;
        }

        ReplaceWfpRuleSet(
            WfpCompiledRuleSet.Empty(
                Math.Max(0, _wfpSession.ActiveGeneration.GetValueOrDefault() + 1)),
            commitGuard);
        _wfpSession.Dispose();
        _wfpSession = null;
        lock (_wfpEvidenceGate)
        {
            _activeWfpRuleSet = null;
        }
    }

    private void ReplaceWfpRuleSet(
        WfpCompiledRuleSet ruleSet,
        WfpTransactionCommitGuard? commitGuard = null)
    {
        var session = _wfpSession
            ?? throw new ProtectionCoordinatorException(
                "runtime.wfp-session-unavailable",
                "The WFP policy session is unavailable.");
        session.ReplaceRuleSet(ruleSet, commitGuard);
        lock (_wfpEvidenceGate)
        {
            _activeWfpRuleSet = ruleSet;
        }
    }

    private RuntimeObservation RequireObservation(PolicySnapshot snapshot)
    {
        var observation = _runtimeState.Observation
            ?? throw new ProtectionCoordinatorException(
                "runtime.observation-missing",
                "No current network observation is available.");
        if (!string.Equals(
                observation.RoleSignature,
                snapshot.Network.RoleSignature,
                StringComparison.Ordinal))
        {
            throw new ProtectionCoordinatorException(
                "runtime.observation-stale",
                "The runtime observation no longer matches the policy topology.");
        }

        return observation;
    }

    private RuntimeConfigurationPlan RequireConfiguration(long generation)
    {
        if (_configuration is null || _configuration.Generation != generation)
        {
            throw new ProtectionCoordinatorException(
                "runtime.helper-configuration-stale",
                "The helper configuration does not match the current generation.");
        }

        return _configuration;
    }

    private static InteractiveUserSession RequireInteractiveSession()
    {
        return new WindowsInteractiveUserSessionResolver().ResolveActive();
    }

    private static ManagedArtifact ToArtifact(SessionConfigurationReceipt receipt)
    {
        return new ManagedArtifact(
            receipt.Path,
            receipt.AppliedSha256,
            receipt.Purpose);
    }

    private static bool IsProcessAlive(int processId)
    {
        try
        {
            using var process = Process.GetProcessById(processId);
            return !process.HasExited;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static void TerminateExactProcessPath(string path)
    {
        foreach (var process in Process.GetProcessesByName(
                     Path.GetFileNameWithoutExtension(path)))
        {
            using (process)
            {
                try
                {
                    if (string.Equals(
                            process.MainModule?.FileName,
                            path,
                            StringComparison.OrdinalIgnoreCase))
                    {
                        process.Kill(entireProcessTree: true);
                        process.WaitForExit(5000);
                    }
                }
                catch (Exception exception) when (
                    exception is InvalidOperationException
                        or System.ComponentModel.Win32Exception
                        or NotSupportedException)
                {
                }
            }
        }
    }

    private static void AddAbsolutePath(HashSet<string> paths, string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path))
        {
            return;
        }

        paths.Add(Path.GetFullPath(path));
    }

    [LoggerMessage(
        EventId = 2401,
        Level = LogLevel.Critical,
        Message = "Baseline recovery remained fail-closed.")]
    private static partial void LogRecoveryFailure(
        ILogger logger,
        Exception exception);
}
