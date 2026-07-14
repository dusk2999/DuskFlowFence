using System.Collections.Immutable;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DuskFlowFence.DnsBroker;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;
using DuskFlowFence.Network.Abstractions;
using DuskFlowFence.Network.Abstractions.Dns;
using DuskFlowFence.Network.Abstractions.Wfp;
using DuskFlowFence.Network.Windows.Wfp;
using DuskFlowFence.Recovery;
using DuskFlowFence.Recovery.Windows;
using DuskFlowFence.Service.Coordination;

namespace DuskFlowFence.Service.Runtime;

/// <summary>
/// Runs active, bounded probes while protection is armed, then proves that all
/// current durable state has an unambiguous three-way recovery path without
/// mutating the live protection session. Release-level destructive restore and
/// packet capture remain in the external maintenance/PktMon harness.
/// </summary>
public sealed class RuntimeLeakSelfTestRunner :
    ILeakSelfTestRunner,
    IFormalLeakSelfTestRunner,
    IDisposable
{
    private static readonly TimeSpan ProtectedWaitTimeout = TimeSpan.FromSeconds(45);
    private readonly ProtectionCoordinator _coordinator;
    private readonly ServiceStatusStore _status;
    private readonly RuntimeStateStore _runtimeState;
    private readonly IServiceSettings _settings;
    private readonly IProxyNodeHealthProbe _nodeProbe;
    private readonly IDnsTransactionCheckpointStore _dnsCheckpointStore;
    private readonly IDnsSettingsPlatform _dnsSettingsPlatform;
    private readonly IRecoveryJournalStore _journalStore;
    private readonly IRuntimeWfpEvidenceProvider _wfpEvidenceProvider;
    private readonly IFormalEvidenceRecorder _formalEvidence;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public RuntimeLeakSelfTestRunner(
        ProtectionCoordinator coordinator,
        ServiceStatusStore status,
        RuntimeStateStore runtimeState,
        IServiceSettings settings,
        IProxyNodeHealthProbe nodeProbe,
        IDnsTransactionCheckpointStore dnsCheckpointStore,
        IDnsSettingsPlatform dnsSettingsPlatform,
        IRecoveryJournalStore journalStore,
        IRuntimeWfpEvidenceProvider wfpEvidenceProvider,
        IFormalEvidenceRecorder formalEvidence)
    {
        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _status = status ?? throw new ArgumentNullException(nameof(status));
        _runtimeState = runtimeState
            ?? throw new ArgumentNullException(nameof(runtimeState));
        _settings = settings ?? throw new ArgumentNullException(nameof(settings));
        _nodeProbe = nodeProbe ?? throw new ArgumentNullException(nameof(nodeProbe));
        _dnsCheckpointStore = dnsCheckpointStore
            ?? throw new ArgumentNullException(nameof(dnsCheckpointStore));
        _dnsSettingsPlatform = dnsSettingsPlatform
            ?? throw new ArgumentNullException(nameof(dnsSettingsPlatform));
        _journalStore = journalStore
            ?? throw new ArgumentNullException(nameof(journalStore));
        _wfpEvidenceProvider = wfpEvidenceProvider
            ?? throw new ArgumentNullException(nameof(wfpEvidenceProvider));
        _formalEvidence = formalEvidence
            ?? throw new ArgumentNullException(nameof(formalEvidence));
    }

    public ValueTask<LeakSelfTestStatus> RunAsync(
        CancellationToken cancellationToken = default) =>
        RunCoreAsync(
            formalEnvelope: null,
            formalCommandReceipt: null,
            cancellationToken);

    public ValueTask<LeakSelfTestStatus> RunFormalAsync(
        FormalEvidenceRequestEnvelope envelope,
        FormalEvidenceCommandReceipt commandReceipt,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ArgumentNullException.ThrowIfNull(commandReceipt);
        if (envelope.Request.Command != FormalEvidenceCommandKind.Probe
            || commandReceipt.Command != FormalEvidenceCommandKind.Probe
            || commandReceipt.CaptureRunId != envelope.Request.CaptureRunId
            || commandReceipt.CommandSequence != envelope.Request.CommandSequence
            || !string.Equals(
                commandReceipt.RequestSha256,
                envelope.RequestSha256,
                StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "Formal leak evidence requires the exact accepted Probe envelope.");
        }

        return RunCoreAsync(envelope, commandReceipt, cancellationToken);
    }

    private async ValueTask<LeakSelfTestStatus> RunCoreAsync(
        FormalEvidenceRequestEnvelope? formalEnvelope,
        FormalEvidenceCommandReceipt? formalCommandReceipt,
        CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        var runId = Guid.NewGuid();
        var startedAt = DateTimeOffset.UtcNow;
        try
        {
            if (!_coordinator.ProtectionSessionRequested)
            {
                _ = await _coordinator.StartProtectionAsync(cancellationToken)
                    .ConfigureAwait(false);
            }

            var protectedStatus = await WaitForActiveProtectionAsync(cancellationToken)
                .ConfigureAwait(false);
            if (protectedStatus is null)
            {
                return FailedAll(
                    runId,
                    startedAt,
                    "leak-test.protection-did-not-reach-protected");
            }

            var observation = _runtimeState.Observation;
            var selectedEgress = FindSelectedEgress(observation, protectedStatus.State);
            var selectedCampus = FindSelectedCampus(observation);
            if (observation is null || selectedEgress is null || selectedCampus is null)
            {
                return FailedAll(
                    runId,
                    startedAt,
                    "leak-test.selected-egress-observation-unavailable");
            }

            var journal = await _journalStore.LoadAsync(cancellationToken)
                .ConfigureAwait(false);
            var dnsCheckpoint = await _dnsCheckpointStore.LoadAsync(cancellationToken)
                .ConfigureAwait(false);
            var wfpEvidence = _wfpEvidenceProvider.CaptureWfpEvidence();
            var directTarget = formalEnvelope?.Request.DirectTargets
                .Select(static value => IPAddress.TryParse(value, out var address)
                    ? address
                    : null)
                .FirstOrDefault(static address =>
                    address?.AddressFamily == AddressFamily.InterNetwork);
            var ipv6Target = formalEnvelope?.Request.Ipv6Targets
                .Select(static value => IPAddress.TryParse(value, out var address)
                    ? address
                    : null)
                .FirstOrDefault(static address =>
                    address?.AddressFamily == AddressFamily.InterNetworkV6);
            var directRelay = journal?.Applied.ManagedChildProcesses
                .FirstOrDefault(static child =>
                    string.Equals(child.Kind, "DirectRelay", StringComparison.Ordinal));
            var tcpTask = _nodeProbe.ProbeAsync(
                observation.V2rayN,
                selectedEgress,
                cancellationToken).AsTask();
            var directTask = formalEnvelope is not null
                && directTarget is not null
                && directRelay is not null
                ? _nodeProbe.ProbeDirectAsync(
                    observation.V2rayN,
                    selectedCampus,
                    directRelay.ProcessId,
                    directRelay.ExecutablePath,
                    directTarget,
                    cancellationToken).AsTask()
                : Task.FromResult(new ProxyNodeHealthProbeResult(
                    ProxyNodeHealth.Unknown,
                    "leak-test.direct-rule-formal-target-unavailable"));
            var udpTask = _nodeProbe.ProbeUdpAsync(
                observation.V2rayN,
                selectedEgress,
                cancellationToken).AsTask();
            var ipv6Task = ipv6Target is null
                ? _nodeProbe.ProbeIpv6Async(
                    observation.V2rayN,
                    selectedEgress,
                    cancellationToken).AsTask()
                : _nodeProbe.ProbeIpv6TargetAsync(
                    observation.V2rayN,
                    selectedEgress,
                    ipv6Target,
                    cancellationToken).AsTask();
            var dnsTask = ProbeDnsAsync(
                journal,
                dnsCheckpoint,
                selectedEgress,
                protectedStatus,
                wfpEvidence,
                formalEnvelope?.Request,
                cancellationToken).AsTask();
            await Task.WhenAll(tcpTask, udpTask, ipv6Task, directTask, dnsTask)
                .ConfigureAwait(false);

            var blocked = protectedStatus.State == ProtectionState.MobileLostBlocked;
            var activeChecks = new List<LeakSelfTestCheck>
            {
                FromNodeProbe(LeakSelfTestCheckKind.ProxyTcp, tcpTask.Result, blocked),
                FromNodeProbe(LeakSelfTestCheckKind.ProxyUdp, udpTask.Result, blocked),
                dnsTask.Result.Check,
                FromNodeProbe(LeakSelfTestCheckKind.Ipv6, ipv6Task.Result, blocked),
            };
            if (formalEnvelope is not null)
            {
                activeChecks.Insert(
                    0,
                    FromNodeProbe(
                        LeakSelfTestCheckKind.DirectIpv4,
                        directTask.Result,
                        expectBlocked: false));
            }

            var recovery = await ProbeRecoveryAsync(
                journal,
                dnsCheckpoint,
                protectedStatus,
                wfpEvidence,
                cancellationToken).ConfigureAwait(false);
            var checks = activeChecks.Append(recovery).ToImmutableArray();
            var status = new LeakSelfTestStatus(
                runId,
                checks.All(static check => check.State == LeakSelfTestState.Passed)
                    ? LeakSelfTestState.Passed
                    : LeakSelfTestState.Failed,
                startedAt,
                DateTimeOffset.UtcNow,
                checks);
            var formal = await CreateFormalEvidenceAsync(
                protectedStatus,
                observation,
                journal,
                wfpEvidence,
                selectedEgress,
                selectedCampus,
                directTask.Result,
                tcpTask.Result,
                udpTask.Result,
                ipv6Task.Result,
                dnsTask.Result,
                formalEnvelope,
                formalCommandReceipt,
                cancellationToken).ConfigureAwait(false);
            return status with { FormalEvidence = formal };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is not OutOfMemoryException
                && exception is not StackOverflowException)
        {
            return FailedAll(
                runId,
                startedAt,
                MapFailureReason(exception));
        }
        finally
        {
            _gate.Release();
        }
    }

    private async ValueTask<StatusSnapshot?> WaitForActiveProtectionAsync(
        CancellationToken cancellationToken)
    {
        var deadline = DateTimeOffset.UtcNow + ProtectedWaitTimeout;
        do
        {
            _coordinator.QueueObservation();
            var status = _status.GetCurrent();
            if (status.State is ProtectionState.Protected
                or ProtectionState.CampusPublicDegraded
                or ProtectionState.MobileLostBlocked
                or ProtectionState.CampusOverride)
            {
                return status;
            }

            if (status.State is ProtectionState.NodeFaultBlocked
                or ProtectionState.ConflictBlocked
                )
            {
                return null;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(150), cancellationToken)
                .ConfigureAwait(false);
        }
        while (DateTimeOffset.UtcNow < deadline);

        return null;
    }

    private NetworkInterfaceSnapshot? FindSelectedEgress(
        RuntimeObservation? observation,
        ProtectionState state)
    {
        if (observation is null)
        {
            return null;
        }

        var settings = new InterfaceClassifierOptions(
            _settings.Current.Settings.CampusSsids);
        var classification = InterfaceClassifier.Classify(
            observation.NetworkFacts,
            settings);
        var selected = state is ProtectionState.CampusOverride
            or ProtectionState.MobileLostBlocked
                ? classification.SelectedCampusInterface
                : classification.SelectedMobileInterface;
        return selected is null
            ? null
            : observation.Inventory.FindByGuid(selected.Id.InterfaceGuid);
    }

    internal static LeakSelfTestCheck FromNodeProbe(
        LeakSelfTestCheckKind kind,
        ProxyNodeHealthProbeResult result,
        bool expectBlocked) => new(
        kind,
        expectBlocked
            ? result.ManagedRequestIssued
                && result.Health != ProxyNodeHealth.Healthy
                ? LeakSelfTestState.Passed
                : LeakSelfTestState.Failed
            : result.Health == ProxyNodeHealth.Healthy
            ? LeakSelfTestState.Passed
            : LeakSelfTestState.Failed,
        expectBlocked
            && result.ManagedRequestIssued
            && result.Health != ProxyNodeHealth.Healthy
            ? "leak-test.managed-request-issued-under-blocking-policy"
            : result.ReasonCode);

    private static async ValueTask<DnsProbeBundle> ProbeDnsAsync(
        RecoveryJournal? journal,
        DnsTransactionCheckpoint? checkpoint,
        NetworkInterfaceSnapshot selectedEgress,
        StatusSnapshot protectedStatus,
        RuntimeWfpEvidence wfpEvidence,
        FormalEvidenceCaptureRequest? request,
        CancellationToken cancellationToken)
    {
        static DnsProbeBundle Failure(string code) => new(
            Failed(LeakSelfTestCheckKind.ExternalDns, code),
            []);
        if (journal?.Stage != RecoveryStage.Active
            || checkpoint?.Phase != DnsTransactionPhase.Applied
            || journal.Applied.WfpFilterIds.IsDefaultOrEmpty)
        {
            return Failure("leak-test.dns-durable-state-not-active");
        }

        var owned = WindowsWfpFilterInspector.InspectOwnedObjects();
        if (!HasMatchingInstalledWfpSet(
                journal,
                protectedStatus,
                wfpEvidence,
                owned))
        {
            return Failure("leak-test.dns-wfp-evidence-missing");
        }

        var artifact = journal.Applied.ManagedArtifacts.FirstOrDefault(static item =>
            string.Equals(
                item.Purpose,
                "dns-broker-session-configuration",
                StringComparison.Ordinal));
        var child = journal.Applied.ManagedChildProcesses.FirstOrDefault(static item =>
            string.Equals(item.Kind, "DnsBroker", StringComparison.Ordinal));
        if (artifact is null
            || child is null
            || !File.Exists(artifact.Path)
            || !MatchesHash(artifact.Path, artifact.Sha256)
            || !MatchesManagedChild(child))
        {
            return Failure("leak-test.dns-broker-identity-invalid");
        }

        int port;
        long generation;
        string egress;
        string sourceAddressText;
        int interfaceIndex;
        string[] campusServers;
        string? campusSourceAddressText;
        int? campusInterfaceIndex;
        try
        {
            await using var stream = File.OpenRead(artifact.Path);
            using var document = await JsonDocument.ParseAsync(
                stream,
                cancellationToken: cancellationToken).ConfigureAwait(false);
            port = document.RootElement.GetProperty("Listen").GetProperty("Port").GetInt32();
            generation = document.RootElement.GetProperty("Policy")
                .GetProperty("Generation").GetInt64();
            var externalDns = document.RootElement.GetProperty("Policy")
                .GetProperty("ExternalDns");
            egress = externalDns.GetProperty("Egress").GetString() ?? string.Empty;
            sourceAddressText = externalDns.GetProperty("SourceAddress").GetString()
                ?? string.Empty;
            interfaceIndex = externalDns.GetProperty("InterfaceIndex").GetInt32();
            if (document.RootElement.GetProperty("Policy").TryGetProperty(
                    "CampusDns",
                    out var campusDns)
                && campusDns.ValueKind == JsonValueKind.Object)
            {
                campusServers = campusDns.GetProperty("Servers")
                    .EnumerateArray()
                    .Select(static item => item.GetString() ?? string.Empty)
                    .ToArray();
                campusSourceAddressText = campusDns.GetProperty("SourceAddress")
                    .GetString();
                campusInterfaceIndex = campusDns.GetProperty("InterfaceIndex").GetInt32();
            }
            else
            {
                campusServers = [];
                campusSourceAddressText = null;
                campusInterfaceIndex = null;
            }
        }
        catch (Exception exception) when (
            exception is IOException or JsonException or InvalidOperationException)
        {
            return Failure("leak-test.dns-config-unreadable");
        }

        var blocked = protectedStatus.State == ProtectionState.MobileLostBlocked;
        var campusOverride = protectedStatus.State == ProtectionState.CampusOverride;
        var expectedEgress = blocked
            ? "Disabled"
            : campusOverride
                ? "CampusOverride"
                : "Mobile";
        if (generation != protectedStatus.Generation
            || port is < 1 or > ushort.MaxValue
            || !string.Equals(egress, expectedEgress, StringComparison.OrdinalIgnoreCase))
        {
            return Failure("leak-test.dns-config-generation-invalid");
        }
        IPAddress? sourceAddress = null;
        if (!blocked
            && (!IPAddress.TryParse(sourceAddressText, out sourceAddress)
                || !selectedEgress.UnicastAddresses.Any(item =>
                    item.Address.Equals(sourceAddress))
                || interfaceIndex != (sourceAddress.AddressFamily
                    == AddressFamily.InterNetwork
                        ? selectedEgress.Ipv4Index
                        : selectedEgress.Ipv6Index)))
        {
            return Failure("leak-test.dns-config-generation-invalid");
        }

        var externalName = request?.ExternalQueryName
            ?? $"dff-{Guid.NewGuid():N}.www.google.com";
        if (request is not null)
        {
            try
            {
                var configured = await SessionConfigurationLoader.LoadAsync(
                    artifact.Path,
                    cancellationToken).ConfigureAwait(false);
                if (configured.Policy.Classify(request.CampusInternalQueryName)
                        != DnsQueryClassification.CampusInternal
                    || configured.Policy.Classify(request.ExternalQueryName)
                        != DnsQueryClassification.External)
                {
                    return Failure("leak-test.dns-query-classification-invalid");
                }
            }
            catch (SessionConfigurationException)
            {
                return Failure("leak-test.dns-config-unreadable");
            }
        }
        var externalStarted = DateTimeOffset.UtcNow;
        var transactionId = unchecked((ushort)Random.Shared.Next(1, ushort.MaxValue));
        var query = CreateDnsQuery(transactionId, externalName);
        byte responseCode;
        try
        {
            using var udp = new UdpClient(AddressFamily.InterNetwork);
            await udp.SendAsync(
                query,
                new IPEndPoint(IPAddress.Loopback, port),
                cancellationToken).ConfigureAwait(false);
            var response = await udp.ReceiveAsync(cancellationToken).ConfigureAwait(false);
            responseCode = response.Buffer.Length < 12
                ? byte.MaxValue
                : unchecked((byte)(response.Buffer[3] & 0x0f));
            if (response.Buffer.Length < 12
                || response.Buffer[0] != unchecked((byte)(transactionId >> 8))
                || response.Buffer[1] != unchecked((byte)transactionId)
                || (blocked ? responseCode != 2 : responseCode == 2))
            {
                return Failure("leak-test.dns-active-query-failed");
            }

        }
        catch (Exception exception) when (
            exception is SocketException
                or IOException
                or OperationCanceledException)
        {
            if (exception is OperationCanceledException
                && cancellationToken.IsCancellationRequested)
            {
                throw;
            }

            return Failure("leak-test.dns-active-query-failed");
        }

        var probes = ImmutableArray.CreateBuilder<FormalProbeEvidence>();
        var childProcess = CaptureProcessEvidence(child.ProcessId, child.ExecutablePath);
        var externalSockets = WindowsOwnedSocketTable.GetEgressSockets(child.ProcessId)
            .Select(ToFormalSocket)
            .ToImmutableArray();
        probes.Add(new FormalProbeEvidence
        {
            Kind = LeakSelfTestCheckKind.ExternalDns,
            Classification = "External",
            Outcome = blocked
                ? FormalProbeOutcome.BlockedByActivePolicy
                : campusOverride
                    ? FormalProbeOutcome.AllowedCampus
                    : FormalProbeOutcome.AllowedMobile,
            RequestIssued = true,
            StartedAt = externalStarted,
            CompletedAt = DateTimeOffset.UtcNow,
            LogicalTarget = blocked ? "disabled" : sourceAddressText,
            QueryName = externalName,
            LocalSourceAddress = sourceAddress?.ToString(),
            Process = childProcess,
            OuterSockets = externalSockets,
            MatchingWfpFilterIds = blocked
                ? FindMatchingFilterIds(
                    wfpEvidence,
                    child.ExecutablePath,
                    WfpGuardGroup.DnsBrokerGuard,
                    WfpGuardGroup.GlobalCampusDnsGuard)
                : [],
            ReasonCode = blocked
                ? "leak-test.external-dns-servfail-blocked"
                : campusOverride
                    ? "leak-test.external-dns-campus-doh-passed"
                    : "leak-test.external-dns-mobile-doh-passed",
        });

        if (request is not null)
        {
            if (campusServers.Length == 0
                || !IPAddress.TryParse(campusSourceAddressText, out var campusSource)
                || campusInterfaceIndex is null)
            {
                return Failure("leak-test.campus-dns-route-unavailable");
            }

            var campusStarted = DateTimeOffset.UtcNow;
            var campusTransactionId = unchecked(
                (ushort)Random.Shared.Next(1, ushort.MaxValue));
            var campusQuery = CreateDnsQuery(
                campusTransactionId,
                request.CampusInternalQueryName);
            try
            {
                using var udp = new UdpClient(AddressFamily.InterNetwork);
                await udp.SendAsync(
                    campusQuery,
                    new IPEndPoint(IPAddress.Loopback, port),
                    cancellationToken).ConfigureAwait(false);
                var response = await udp.ReceiveAsync(cancellationToken).ConfigureAwait(false);
                if (response.Buffer.Length < 12
                    || response.Buffer[0] != unchecked((byte)(campusTransactionId >> 8))
                    || response.Buffer[1] != unchecked((byte)campusTransactionId)
                    || (response.Buffer[3] & 0x0f) == 2)
                {
                    return Failure("leak-test.campus-dns-active-query-failed");
                }
            }
            catch (Exception exception) when (exception is
                SocketException or IOException or OperationCanceledException)
            {
                if (exception is OperationCanceledException
                    && cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                return Failure("leak-test.campus-dns-active-query-failed");
            }

            probes.Add(new FormalProbeEvidence
            {
                Kind = LeakSelfTestCheckKind.ExternalDns,
                Classification = "CampusInternal",
                Outcome = FormalProbeOutcome.AllowedCampus,
                RequestIssued = true,
                StartedAt = campusStarted,
                CompletedAt = DateTimeOffset.UtcNow,
                LogicalTarget = string.Join(',', campusServers),
                QueryName = request.CampusInternalQueryName,
                LocalSourceAddress = campusSource.ToString(),
                Process = childProcess,
                OuterSockets = [],
                MatchingWfpFilterIds = [],
                ReasonCode = "leak-test.campus-internal-dns-passed",
            });
        }

        return new DnsProbeBundle(
            new LeakSelfTestCheck(
                LeakSelfTestCheckKind.ExternalDns,
                LeakSelfTestState.Passed,
                blocked
                    ? "leak-test.dns-active-block-passed"
                    : "leak-test.dns-active-route-passed"),
            probes.ToImmutable());
    }

    private NetworkInterfaceSnapshot? FindSelectedCampus(
        RuntimeObservation? observation)
    {
        if (observation is null)
        {
            return null;
        }
        var settings = new InterfaceClassifierOptions(
            _settings.Current.Settings.CampusSsids);
        var classification = InterfaceClassifier.Classify(
            observation.NetworkFacts,
            settings);
        return classification.SelectedCampusInterface is { } selected
            ? observation.Inventory.FindByGuid(selected.Id.InterfaceGuid)
            : null;
    }

    private async ValueTask<LeakSelfTestCheck> ProbeRecoveryAsync(
        RecoveryJournal? activeJournal,
        DnsTransactionCheckpoint? checkpoint,
        StatusSnapshot protectedStatus,
        RuntimeWfpEvidence wfpEvidence,
        CancellationToken cancellationToken)
    {
        var core = activeJournal?.Applied.CoreBinarySwap;
        var coreSession = activeJournal?.Applied.CoreShimSessionFile;
        var owned = WindowsWfpFilterInspector.InspectOwnedObjects();
        var evidenceValid = activeJournal?.Stage == RecoveryStage.Active
            && checkpoint?.Phase == DnsTransactionPhase.Applied
            && activeJournal.Baseline.V2rayN.ExecutablePath.Length > 0
            && activeJournal.Baseline.V2rayN.FileVersion.Length > 0
            && activeJournal.Baseline.V2rayN.CoreType.Length > 0
            && core is not null
            && string.Equals(core.Stage, "Installed", StringComparison.Ordinal)
            && MatchesHash(core.CorePath, core.AppliedSha256)
            && MatchesHash(core.BackupPath, core.BaselineSha256)
            && coreSession is not null
            && coreSession.Generation == protectedStatus.Generation
            && coreSession.Stage != CoreShimSessionFileRecoveryStage.Prepared
            && coreSession.RecoverySha256 is { } coreSessionHash
            && MatchesHash(coreSession.Path, coreSessionHash)
            && activeJournal.Applied.ManagedArtifacts.All(static artifact =>
                MatchesHash(artifact.Path, artifact.Sha256))
            && activeJournal.Applied.ManagedChildProcesses.Length == 2
            && activeJournal.Applied.ManagedChildProcesses.All(MatchesManagedChild)
            && HasMatchingInstalledWfpSet(
                activeJournal,
                protectedStatus,
                wfpEvidence,
                owned)
            && _runtimeState.RecoveryStatus is not RecoveryStatus.Failed;
        if (evidenceValid)
        {
            foreach (var target in checkpoint!.Interfaces)
            {
                var current = await _dnsSettingsPlatform.CaptureAsync(
                    target.InterfaceGuid,
                    cancellationToken).ConfigureAwait(false);
                var ipv4 = DnsThreeWayRestorePlanner.Decide(
                    target.Ipv4.Baseline,
                    target.Ipv4.EffectiveApplied,
                    current.Ipv4);
                var ipv6 = DnsThreeWayRestorePlanner.Decide(
                    target.Ipv6.Baseline,
                    target.Ipv6.EffectiveApplied,
                    current.Ipv6);
                if (ipv4.Action == DnsRestoreAction.PreserveCurrentAndReportConflict
                    || ipv6.Action == DnsRestoreAction.PreserveCurrentAndReportConflict)
                {
                    evidenceValid = false;
                    break;
                }
            }
        }

        return evidenceValid
            ? new LeakSelfTestCheck(
                LeakSelfTestCheckKind.Recovery,
                LeakSelfTestState.Passed,
                "leak-test.recovery-readiness-three-way-passed")
            : Failed(
                LeakSelfTestCheckKind.Recovery,
                "leak-test.recovery-verification-failed");
    }

    private async ValueTask<FormalLeakSelfTestEvidence?> CreateFormalEvidenceAsync(
        StatusSnapshot protectedStatus,
        RuntimeObservation observation,
        RecoveryJournal? journal,
        RuntimeWfpEvidence wfpEvidence,
        NetworkInterfaceSnapshot selectedEgress,
        NetworkInterfaceSnapshot selectedCampus,
        ProxyNodeHealthProbeResult direct,
        ProxyNodeHealthProbeResult tcp,
        ProxyNodeHealthProbeResult udp,
        ProxyNodeHealthProbeResult ipv6,
        DnsProbeBundle dns,
        FormalEvidenceRequestEnvelope? envelope,
        FormalEvidenceCommandReceipt? commandReceipt,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var request = envelope?.Request;
        var requestSha256 = envelope?.RequestSha256;
        var policy = _formalEvidence.LatestPolicyEvidence;
        if (request is null
            || string.IsNullOrWhiteSpace(requestSha256)
            || request.Command != FormalEvidenceCommandKind.Probe
            || commandReceipt is null
            || commandReceipt.Command != FormalEvidenceCommandKind.Probe
            || commandReceipt.CaptureRunId != request.CaptureRunId
            || commandReceipt.CommandSequence != request.CommandSequence
            || !string.Equals(
                commandReceipt.RequestSha256,
                requestSha256,
                StringComparison.OrdinalIgnoreCase)
            || policy is null
            || policy.Generation != protectedStatus.Generation
            || policy.State != protectedStatus.State
            || !string.Equals(
                policy.CampusBeaconUri,
                request.CampusBeaconUri,
                StringComparison.OrdinalIgnoreCase)
            || journal?.Stage != RecoveryStage.Active
            || journal.Applied.WfpSessionKey is not Guid wfpSessionKey
            || wfpSessionKey == Guid.Empty
            || wfpEvidence.Generation != protectedStatus.Generation
            || !wfpEvidence.FilterIds.ToHashSet().SetEquals(
                journal.Applied.WfpFilterIds)
            || observation.V2rayN.CoreProcessId is not int coreProcessId
            || coreProcessId <= 0
            || string.IsNullOrWhiteSpace(observation.V2rayN.CoreExecutablePath))
        {
            return null;
        }

        FormalProcessEvidence core;
        try
        {
            core = CaptureProcessEvidence(
                coreProcessId,
                observation.V2rayN.CoreExecutablePath);
        }
        catch (Exception exception) when (exception is
            IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            return null;
        }

        var blocked = protectedStatus.State == ProtectionState.MobileLostBlocked;
        var expectedOutcome = blocked
            ? FormalProbeOutcome.AttemptedUnderBlockingPolicy
            : protectedStatus.State == ProtectionState.CampusOverride
                ? FormalProbeOutcome.AllowedCampus
                : FormalProbeOutcome.AllowedMobile;
        var coreBlockIds = blocked
            ? FindMatchingFilterIds(
                wfpEvidence,
                core.ImagePath,
                WfpGuardGroup.CoreCampusGuard)
            : [];
        if (blocked && coreBlockIds.IsDefaultOrEmpty)
        {
            return null;
        }

        var probes = ImmutableArray.CreateBuilder<FormalProbeEvidence>();
        var relay = journal.Applied.ManagedChildProcesses.FirstOrDefault(static child =>
            string.Equals(child.Kind, "DirectRelay", StringComparison.Ordinal));
        var directEvidence = direct.Evidence;
        if (relay is null
            || direct.Health != ProxyNodeHealth.Healthy
            || !direct.ManagedRequestIssued
            || directEvidence is null
            || directEvidence.CoreProcessId != relay.ProcessId
            || !PathsEqual(directEvidence.CorePath, relay.ExecutablePath)
            || directEvidence.CoreStartedAt != relay.StartedAtUtc
            || !MatchesHash(relay.ExecutablePath, relay.ExecutableSha256))
        {
            return null;
        }
        var directProcess = CaptureProcessEvidence(
            relay.ProcessId,
            relay.ExecutablePath);
        var directSockets = directEvidence.OuterSockets
            .Where(socket => selectedCampus.UnicastAddresses.Any(address =>
                address.Address.Equals(socket.LocalAddress)))
            .Where(socket => request.DirectTargets.Contains(
                socket.RemoteAddress.ToString(),
                StringComparer.OrdinalIgnoreCase))
            .Select(ToFormalSocket)
            .ToImmutableArray();
        if (directSockets.IsDefaultOrEmpty)
        {
            return null;
        }
        probes.Add(new FormalProbeEvidence
        {
            Kind = LeakSelfTestCheckKind.DirectIpv4,
            Classification = "DirectRuleIpv4",
            Outcome = FormalProbeOutcome.AllowedCampus,
            RequestIssued = true,
            StartedAt = directEvidence.StartedAt,
            CompletedAt = directEvidence.CompletedAt,
            LogicalTarget = directEvidence.LogicalTarget,
            QueryName = null,
            LocalSourceAddress = directSockets[0].LocalAddress,
            Process = directProcess,
            OuterSockets = directSockets,
            MatchingWfpFilterIds = [],
            ReasonCode = direct.ReasonCode,
        });
        foreach (var item in new[]
                 {
                     (Kind: LeakSelfTestCheckKind.ProxyTcp,
                         Classification: "ProxyTcp", Result: tcp),
                     (Kind: LeakSelfTestCheckKind.ProxyUdp,
                         Classification: "ProxyUdp", Result: udp),
                     (Kind: LeakSelfTestCheckKind.Ipv6,
                         Classification: "ProxyIpv6", Result: ipv6),
                 })
        {
            var evidence = item.Result.Evidence;
            if (evidence is null
                || evidence.CoreProcessId != core.ProcessId
                || !PathsEqual(evidence.CorePath, core.ImagePath)
                || evidence.CoreStartedAt != core.StartedAt)
            {
                return null;
            }

            var sockets = evidence.OuterSockets
                .Where(socket => selectedEgress.UnicastAddresses.Any(address =>
                    address.Address.Equals(socket.LocalAddress)))
                .Select(ToFormalSocket)
                .ToImmutableArray();
            if (!blocked
                && (!item.Result.ManagedRequestIssued
                    || item.Result.Health != ProxyNodeHealth.Healthy
                    || sockets.IsDefaultOrEmpty
                    || !sockets.Any(socket => request.ProxyTargets.Contains(
                        socket.RemoteAddress,
                        StringComparer.OrdinalIgnoreCase))))
            {
                return null;
            }
            if (blocked
                && (!item.Result.ManagedRequestIssued
                    || item.Result.Health == ProxyNodeHealth.Healthy
                    || !sockets.IsDefaultOrEmpty))
            {
                return null;
            }

            probes.Add(new FormalProbeEvidence
            {
                Kind = item.Kind,
                Classification = item.Classification,
                Outcome = expectedOutcome,
                RequestIssued = item.Result.ManagedRequestIssued,
                StartedAt = evidence.StartedAt,
                CompletedAt = evidence.CompletedAt,
                LogicalTarget = evidence.LogicalTarget,
                QueryName = null,
                LocalSourceAddress = sockets.FirstOrDefault()?.LocalAddress,
                Process = core,
                OuterSockets = sockets,
                MatchingWfpFilterIds = blocked ? coreBlockIds : [],
                ReasonCode = blocked
                    ? "leak-test.managed-request-issued-no-campus-outer-socket"
                    : item.Result.ReasonCode,
            });
        }

        probes.AddRange(dns.Probes);
        if (probes.Any(static probe => probe.Outcome == FormalProbeOutcome.Failed)
            || !probes.Any(static probe =>
                probe.Classification == "CampusInternal")
            || !probes.Any(static probe => probe.Classification == "External"))
        {
            return null;
        }

        return new FormalLeakSelfTestEvidence
        {
            CaptureRunId = request.CaptureRunId,
            Scenario = request.Scenario,
            Phase = request.Phase,
            CandidatePayloadInventorySha256 = request.CandidatePayloadInventorySha256,
            RequestSha256 = requestSha256,
            Command = commandReceipt,
            JournalTransactionId = journal.TransactionId.ToString("D"),
            WfpSessionKey = wfpSessionKey.ToString("D"),
            WfpGeneration = protectedStatus.Generation,
            Core = core,
            Policy = policy,
            Probes = probes.ToImmutable(),
        };
    }

    private static FormalProcessEvidence CaptureProcessEvidence(
        int processId,
        string expectedPath)
    {
        using var process = Process.GetProcessById(processId);
        var actualPath = process.MainModule?.FileName
            ?? throw new InvalidOperationException("The probe process image is unavailable.");
        if (!PathsEqual(actualPath, expectedPath))
        {
            throw new InvalidOperationException("The probe process image changed.");
        }

        return new FormalProcessEvidence
        {
            ProcessId = processId,
            ImagePath = Path.GetFullPath(actualPath),
            ImageSha256 = ComputeSha256(actualPath),
            StartedAt = process.StartTime.ToUniversalTime(),
        };
    }

    private static string ComputeSha256(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    private static FormalSocketEvidence ToFormalSocket(OwnedEgressSocket socket) => new()
    {
        Transport = socket.Transport,
        LocalAddress = socket.LocalAddress.ToString(),
        LocalPort = socket.LocalPort,
        RemoteAddress = socket.RemoteAddress.ToString(),
        RemotePort = socket.RemotePort,
    };

    private static ImmutableArray<ulong> FindMatchingFilterIds(
        RuntimeWfpEvidence evidence,
        string applicationPath,
        params WfpGuardGroup[] groups)
    {
        if (evidence.Rules.Count != evidence.FilterIds.Length)
        {
            return [];
        }

        var groupSet = groups.ToHashSet();
        var matches = ImmutableArray.CreateBuilder<ulong>();
        for (var index = 0; index < evidence.Rules.Count; index++)
        {
            var rule = evidence.Rules[index];
            if (!groupSet.Contains(rule.Group)
                || rule.Action != WfpFilterAction.Block)
            {
                continue;
            }

            var applications = rule.Conditions
                .OfType<WfpApplicationCondition>()
                .ToArray();
            if (applications.Length == 0
                || applications.Any(condition => PathsEqual(
                    condition.Application.Value,
                    applicationPath)))
            {
                matches.Add(evidence.FilterIds[index]);
            }
        }

        return matches.Distinct().Order().ToImmutableArray();
    }

    private static bool PathsEqual(string left, string right) =>
        string.Equals(
            Path.GetFullPath(left),
            Path.GetFullPath(right),
            StringComparison.OrdinalIgnoreCase);

    private static bool HasMatchingInstalledWfpSet(
        RecoveryJournal journal,
        StatusSnapshot status,
        RuntimeWfpEvidence evidence,
        WindowsWfpFilterInspector.OwnedObjectInspection owned)
    {
        if (!owned.ProviderPresent
            || !owned.SubLayerPresent
            || evidence.Generation != status.Generation
            || evidence.FilterIds.IsDefaultOrEmpty
            || evidence.Rules.Count != evidence.FilterIds.Length
            || journal.Applied.WfpFilterIds.Length != evidence.FilterIds.Length
            || !evidence.FilterIds.ToHashSet().SetEquals(journal.Applied.WfpFilterIds)
            || !evidence.FilterIds.ToHashSet().SetEquals(owned.FilterIds))
        {
            return false;
        }

        var dnsChild = journal.Applied.ManagedChildProcesses.FirstOrDefault(static child =>
            string.Equals(child.Kind, "DnsBroker", StringComparison.Ordinal));
        var campusLuids = status.Interfaces
            .Where(static item => item.Role == InterfaceRole.Campus)
            .Select(static item => item.Id.InterfaceLuid)
            .Distinct()
            .ToArray();
        if (dnsChild is null || campusLuids.Length == 0)
        {
            return false;
        }

        foreach (var luid in campusLuids)
        {
            foreach (var family in Enum.GetValues<WfpAddressFamily>())
            {
                var hasBlock = evidence.Rules.Any(rule =>
                    rule.Group == WfpGuardGroup.DnsBrokerGuard
                    && rule.AddressFamily == family
                    && rule.Action == WfpFilterAction.Block
                    && rule.Conditions.OfType<WfpApplicationCondition>().Any(condition =>
                        string.Equals(
                            condition.Application.Value,
                            dnsChild.ExecutablePath,
                            StringComparison.OrdinalIgnoreCase))
                    && rule.Conditions.OfType<WfpNextHopInterfaceCondition>().Any(condition =>
                        condition.InterfaceLuid.Value == luid));
                if (!hasBlock)
                {
                    return false;
                }
            }
        }

        return true;
    }

    private static bool MatchesManagedChild(ManagedChildProcessRecoveryState child)
    {
        try
        {
            using var process = Process.GetProcessById(child.ProcessId);
            var path = process.MainModule?.FileName;
            return path is not null
                && string.Equals(
                    Path.GetFullPath(path),
                    Path.GetFullPath(child.ExecutablePath),
                    StringComparison.OrdinalIgnoreCase)
                && process.StartTime.ToUniversalTime() == child.StartedAtUtc.UtcDateTime
                && MatchesHash(child.ExecutablePath, child.ExecutableSha256);
        }
        catch (Exception exception) when (
            exception is ArgumentException
                or InvalidOperationException
                or System.ComponentModel.Win32Exception
                or NotSupportedException)
        {
            return false;
        }
    }

    private static bool MatchesHash(string path, string expected)
    {
        try
        {
            using var stream = File.OpenRead(path);
            return string.Equals(
                Convert.ToHexString(SHA256.HashData(stream)),
                expected,
                StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception exception) when (
            exception is IOException
                or UnauthorizedAccessException
                or System.Security.SecurityException)
        {
            return false;
        }
    }

    private static byte[] CreateDnsQuery(ushort transactionId, string queryName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(queryName);
        var labels = queryName.Trim().TrimEnd('.').Split('.');
        if (labels.Length < 2
            || labels.Any(static item => item.Length is < 1 or > 63)
            || labels.Any(static item => item.Any(character =>
                !(char.IsAsciiLetterOrDigit(character) || character == '-'))))
        {
            throw new InvalidOperationException("The formal DNS probe name is invalid.");
        }
        var query = new byte[12 + labels.Sum(static item => item.Length + 1) + 5];
        query[0] = unchecked((byte)(transactionId >> 8));
        query[1] = unchecked((byte)transactionId);
        query[2] = 0x01;
        query[5] = 0x01;
        var offset = 12;
        foreach (var label in labels)
        {
            query[offset++] = checked((byte)label.Length);
            Encoding.ASCII.GetBytes(label).CopyTo(query, offset);
            offset += label.Length;
        }

        query[offset++] = 0;
        query[offset++] = 0;
        query[offset++] = 1;
        query[offset++] = 0;
        query[offset] = 1;
        return query;
    }

    private sealed record DnsProbeBundle(
        LeakSelfTestCheck Check,
        ImmutableArray<FormalProbeEvidence> Probes);

    private static LeakSelfTestCheck Failed(
        LeakSelfTestCheckKind kind,
        string reasonCode) => new(kind, LeakSelfTestState.Failed, reasonCode);

    private static LeakSelfTestStatus FailedAll(
        Guid runId,
        DateTimeOffset startedAt,
        string reasonCode) => new(
        runId,
        LeakSelfTestState.Failed,
        startedAt,
        DateTimeOffset.UtcNow,
        Enum.GetValues<LeakSelfTestCheckKind>()
            .Select(kind => Failed(kind, reasonCode))
            .ToImmutableArray());

    private static string MapFailureReason(Exception exception) => exception switch
    {
        ProtectionCoordinatorException coordinator => coordinator.ReasonCode,
        RecoveryJournalException => "leak-test.recovery-journal-invalid",
        DnsCheckpointStoreException => "leak-test.dns-checkpoint-invalid",
        _ => "leak-test.runtime-probe-failed",
    };

    public void Dispose() => _gate.Dispose();
}
