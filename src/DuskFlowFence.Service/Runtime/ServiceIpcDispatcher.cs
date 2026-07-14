using System.Collections.Immutable;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;
using DuskFlowFence.Recovery;
using DuskFlowFence.Service.Coordination;

namespace DuskFlowFence.Service.Runtime;

public interface ILeakSelfTestRunner
{
    ValueTask<LeakSelfTestStatus> RunAsync(
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Separate capability used only by the protected formal-evidence mailbox.
/// Normal app IPC cannot request service-authored formal receipts.
/// </summary>
public interface IFormalLeakSelfTestRunner
{
    ValueTask<LeakSelfTestStatus> RunFormalAsync(
        FormalEvidenceRequestEnvelope envelope,
        FormalEvidenceCommandReceipt commandReceipt,
        CancellationToken cancellationToken = default);
}

public sealed class FailClosedLeakSelfTestRunner :
    ILeakSelfTestRunner,
    IFormalLeakSelfTestRunner
{
    public ValueTask<LeakSelfTestStatus> RunAsync(
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var now = DateTimeOffset.UtcNow;
        return ValueTask.FromResult(new LeakSelfTestStatus(
            Guid.NewGuid(),
            LeakSelfTestState.Unavailable,
            now,
            now,
            Enum.GetValues<LeakSelfTestCheckKind>()
                .Select(static kind => new LeakSelfTestCheck(
                    kind,
                    LeakSelfTestState.Unavailable,
                    "leak-test.production-probe-not-configured"))
                .ToImmutableArray()));
    }

    public ValueTask<LeakSelfTestStatus> RunFormalAsync(
        FormalEvidenceRequestEnvelope envelope,
        FormalEvidenceCommandReceipt commandReceipt,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ArgumentNullException.ThrowIfNull(commandReceipt);
        return RunAsync(cancellationToken);
    }
}

public sealed class ServiceIpcDispatcher : IServiceIpcDispatcher
{
    private readonly ProtectionCoordinator _coordinator;
    private readonly IServiceSettings _settings;
    private readonly ServiceStatusStore _status;
    private readonly ILeakSelfTestRunner _leakSelfTest;
    private readonly ServiceLeaseManager? _leaseManager;
    private readonly IFormalEvidenceRecorder _formalEvidence;
    private readonly IRecoveryJournalStore? _journalStore;
    private readonly TimeProvider _timeProvider;
    private readonly object _challengeGate = new();
    private CampusOverrideRiskChallenge? _riskChallenge;

    public ServiceIpcDispatcher(
        ProtectionCoordinator coordinator,
        IServiceSettings settings,
        ServiceStatusStore status,
        ILeakSelfTestRunner leakSelfTest)
        : this(
            coordinator,
            settings,
            status,
            leakSelfTest,
            leaseManager: null,
            NullFormalEvidenceRecorder.Instance,
            journalStore: null,
            TimeProvider.System)
    {
    }

    public ServiceIpcDispatcher(
        ProtectionCoordinator coordinator,
        IServiceSettings settings,
        ServiceStatusStore status,
        ILeakSelfTestRunner leakSelfTest,
        ServiceLeaseManager? leaseManager,
        IFormalEvidenceRecorder formalEvidence)
        : this(
            coordinator,
            settings,
            status,
            leakSelfTest,
            leaseManager,
            formalEvidence,
            journalStore: null,
            TimeProvider.System)
    {
    }

    public ServiceIpcDispatcher(
        ProtectionCoordinator coordinator,
        IServiceSettings settings,
        ServiceStatusStore status,
        ILeakSelfTestRunner leakSelfTest,
        ServiceLeaseManager? leaseManager,
        IFormalEvidenceRecorder formalEvidence,
        IRecoveryJournalStore? journalStore,
        TimeProvider timeProvider)
    {
        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _settings = settings ?? throw new ArgumentNullException(nameof(settings));
        _status = status ?? throw new ArgumentNullException(nameof(status));
        _leakSelfTest = leakSelfTest
            ?? throw new ArgumentNullException(nameof(leakSelfTest));
        _leaseManager = leaseManager;
        _formalEvidence = formalEvidence
            ?? throw new ArgumentNullException(nameof(formalEvidence));
        _journalStore = journalStore;
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
    }

    public async ValueTask<IpcDispatchResult> DispatchAsync(
        ClientCommand command,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(command);
        if (RequiresFreshStatus(command.Kind)
            && command.ExpectedStatusSequence != _status.CurrentSequence)
        {
            return Result(
                CommandResultCode.Conflict,
                "ipc.status-sequence-stale");
        }

        var result = command.Kind switch
        {
            ClientCommandKind.GetStatus or ClientCommandKind.Heartbeat =>
                Result(CommandResultCode.Accepted, "ipc.status-current"),
            ClientCommandKind.StartProtection => await StartProtectionAsync(
                cancellationToken).ConfigureAwait(false),
            ClientCommandKind.RequestCampusOverrideRiskChallenge =>
                await RequestCampusOverrideRiskChallengeAsync(
                    command,
                    cancellationToken).ConfigureAwait(false),
            ClientCommandKind.AuthorizeCampusForCurrentOutage =>
                await ApplyOutageCommandAsync(
                    command,
                    PolicyCommandKind.AuthorizeCampusForCurrentOutage,
                    requireRiskConfirmation: true,
                    cancellationToken).ConfigureAwait(false),
            ClientCommandKind.ContinueBlocking => await ApplyOutageCommandAsync(
                command,
                PolicyCommandKind.ContinueBlocking,
                requireRiskConfirmation: false,
                cancellationToken).ConfigureAwait(false),
            ClientCommandKind.ReopenBlockedStatePrompt => await ApplyOutageCommandAsync(
                command,
                PolicyCommandKind.ReopenBlockedStatePrompt,
                requireRiskConfirmation: false,
                cancellationToken).ConfigureAwait(false),
            ClientCommandKind.RevokeCampusOverride => await ApplyOutageCommandAsync(
                command,
                PolicyCommandKind.RevokeCampusOverride,
                requireRiskConfirmation: false,
                cancellationToken).ConfigureAwait(false),
            ClientCommandKind.RefreshObservation => RefreshObservation(),
            ClientCommandKind.ValidateSettings => ValidateSettings(command),
            ClientCommandKind.SaveSettings => await SaveSettingsAsync(
                command,
                cancellationToken).ConfigureAwait(false),
            ClientCommandKind.RunLeakSelfTest => await RunLeakSelfTestAsync(
                cancellationToken).ConfigureAwait(false),
            ClientCommandKind.ExitAndRestore => await ExitAndRestoreAsync(
                command,
                cancellationToken).ConfigureAwait(false),
            ClientCommandKind.OpenNetworkSettingsAcknowledged =>
                Result(CommandResultCode.Accepted, "ipc.network-settings-acknowledged"),
            _ => Result(CommandResultCode.Rejected, "ipc.command-unsupported"),
        };
        RecordAcceptedCommand(command, result);
        return result;
    }

    private async ValueTask<IpcDispatchResult> StartProtectionAsync(
        CancellationToken cancellationToken)
    {
        var validation = _settings.Validate(
            _settings.Current.Settings,
            requireProtectionReady: true);
        if (!validation.IsValid)
        {
            return Result(
                CommandResultCode.Rejected,
                validation.Issues.First(static issue =>
                    issue.Severity
                        == Configuration.SettingsValidationSeverity.Error).Code);
        }

        var result = await _coordinator.StartProtectionAsync(cancellationToken)
            .ConfigureAwait(false);
        return CoordinatorResult(result);
    }

    private async ValueTask<IpcDispatchResult> ApplyOutageCommandAsync(
        ClientCommand command,
        PolicyCommandKind kind,
        bool requireRiskConfirmation,
        CancellationToken cancellationToken)
    {
        if (command.OutageId is null)
        {
            return Result(CommandResultCode.StaleOutage, "ipc.outage-id-required");
        }

        if (requireRiskConfirmation && !command.RiskConfirmed)
        {
            return Result(
                CommandResultCode.Rejected,
                "ipc.campus-override-risk-not-confirmed");
        }

        if (requireRiskConfirmation
            && !await ConsumeCampusOverrideRiskChallengeAsync(
                command,
                cancellationToken).ConfigureAwait(false))
        {
            return Result(
                CommandResultCode.Rejected,
                "ipc.campus-override-risk-challenge-invalid");
        }

        var result = await _coordinator.ApplyPolicyCommandAsync(
            PolicyCommand.ForOutage(kind, command.OutageId.Value),
            cancellationToken).ConfigureAwait(false);
        return CoordinatorResult(result);
    }

    private IpcDispatchResult RefreshObservation()
    {
        _coordinator.QueueObservation();
        return Result(CommandResultCode.Accepted, "ipc.observation-queued");
    }

    private IpcDispatchResult ValidateSettings(ClientCommand command)
    {
        if (command.Settings is null)
        {
            return Result(CommandResultCode.Rejected, "ipc.settings-required");
        }

        var validation = _settings.Validate(
            command.Settings,
            requireProtectionReady: true);
        return Result(
            validation.IsValid
                ? CommandResultCode.Accepted
                : CommandResultCode.Rejected,
            validation.IsValid
                ? "ipc.settings-valid"
                : validation.Issues.First(static issue =>
                    issue.Severity
                        == Configuration.SettingsValidationSeverity.Error).Code);
    }

    private async ValueTask<IpcDispatchResult> SaveSettingsAsync(
        ClientCommand command,
        CancellationToken cancellationToken)
    {
        if (command.Settings is null || command.ExpectedSettingsRevision is null)
        {
            return Result(CommandResultCode.Rejected, "ipc.settings-and-revision-required");
        }

        var saved = await _settings.SaveAsync(
            command.ExpectedSettingsRevision.Value,
            command.Settings,
            cancellationToken).ConfigureAwait(false);
        if (saved.RevisionConflict)
        {
            return Result(CommandResultCode.Conflict, "ipc.settings-revision-stale");
        }

        if (!saved.Saved)
        {
            return Result(
                CommandResultCode.Rejected,
                saved.Snapshot.Validation.Issues.First(static issue =>
                    issue.Severity
                        == Configuration.SettingsValidationSeverity.Error).Code);
        }

        _coordinator.QueueRuntimeReconciliation();
        return Result(CommandResultCode.Accepted, "ipc.settings-saved");
    }

    private async ValueTask<IpcDispatchResult> RunLeakSelfTestAsync(
        CancellationToken cancellationToken)
    {
        var validation = _settings.Validate(
            _settings.Current.Settings,
            requireProtectionReady: true);
        if (!validation.IsValid)
        {
            return Result(
                CommandResultCode.Rejected,
                validation.Issues.First(static issue =>
                    issue.Severity
                        == Configuration.SettingsValidationSeverity.Error).Code);
        }

        var result = await _leakSelfTest.RunAsync(cancellationToken)
            .ConfigureAwait(false);
        _status.SetLeakSelfTest(result);
        return Result(
            result.State == LeakSelfTestState.Passed
                ? CommandResultCode.Accepted
                : CommandResultCode.Rejected,
            result.State == LeakSelfTestState.Passed
                ? "ipc.leak-test-passed"
                : "ipc.leak-test-not-passed");
    }

    private async ValueTask<IpcDispatchResult> ExitAndRestoreAsync(
        ClientCommand command,
        CancellationToken cancellationToken)
    {
        ServiceLeaseSnapshot? lease = null;
        if (_leaseManager?.TryGetActive(command.LeaseId, out lease) == true
            && lease is not null)
        {
            _formalEvidence.RecordRecovery(
                FormalRecoveryTriggerKind.ExplicitExit,
                lease,
                completed: false);
        }

        var result = await _coordinator.ExitAndRestoreAsync(cancellationToken)
            .ConfigureAwait(false);
        if (result.Accepted && lease is not null)
        {
            _formalEvidence.RecordRecovery(
                FormalRecoveryTriggerKind.ExplicitExit,
                lease,
                completed: true);
        }
        return CoordinatorResult(result);
    }

    private async ValueTask<IpcDispatchResult> RequestCampusOverrideRiskChallengeAsync(
        ClientCommand command,
        CancellationToken cancellationToken)
    {
        if (command.OutageId is null)
        {
            return Result(CommandResultCode.StaleOutage, "ipc.outage-id-required");
        }
        if (_leaseManager?.TryGetActive(command.LeaseId, out var lease) != true
            || lease is null
            || _journalStore is null)
        {
            return Result(CommandResultCode.InvalidLease, "ipc.risk-challenge-lease-invalid");
        }

        var status = _status.GetCurrent();
        if (status.State != ProtectionState.MobileLostBlocked
            || status.ActiveOutageId != command.OutageId
            || !status.CanOfferCampusOverride)
        {
            return Result(CommandResultCode.StaleOutage, "ipc.risk-challenge-outage-stale");
        }

        var journal = await _journalStore.LoadAsync(cancellationToken)
            .ConfigureAwait(false);
        if (journal?.Stage != RecoveryStage.Active
            || journal.Applied.WfpSessionKey is not Guid wfpSessionKey
            || wfpSessionKey == Guid.Empty)
        {
            return Result(CommandResultCode.Rejected, "ipc.risk-challenge-runtime-not-active");
        }

        var now = _timeProvider.GetUtcNow();
        var challenge = new CampusOverrideRiskChallenge(
            Guid.NewGuid(),
            lease.LeaseId,
            command.OutageId.Value,
            journal.TransactionId,
            wfpSessionKey,
            status.Generation,
            now,
            now.AddSeconds(30));
        lock (_challengeGate)
        {
            _riskChallenge = challenge;
        }

        return Result(CommandResultCode.Accepted, "ipc.risk-challenge-issued") with
        {
            RiskChallengeId = challenge.ChallengeId,
            RiskChallengeExpiresAt = challenge.ExpiresAt,
        };
    }

    private async ValueTask<bool> ConsumeCampusOverrideRiskChallengeAsync(
        ClientCommand command,
        CancellationToken cancellationToken)
    {
        if (command.RiskChallengeId is not Guid challengeId
            || challengeId == Guid.Empty
            || command.OutageId is null
            || _journalStore is null)
        {
            return false;
        }

        CampusOverrideRiskChallenge? challenge;
        lock (_challengeGate)
        {
            challenge = _riskChallenge;
            if (challenge is null
                || challenge.ChallengeId != challengeId
                || challenge.LeaseId != command.LeaseId
                || challenge.OutageId != command.OutageId
                || _timeProvider.GetUtcNow() > challenge.ExpiresAt)
            {
                return false;
            }

            // One-time even if a later journal/status check rejects it.
            _riskChallenge = null;
        }

        var status = _status.GetCurrent();
        if (status.State != ProtectionState.MobileLostBlocked
            || status.Generation != challenge.Generation
            || status.ActiveOutageId != challenge.OutageId)
        {
            return false;
        }
        var journal = await _journalStore.LoadAsync(cancellationToken)
            .ConfigureAwait(false);
        return journal?.Stage == RecoveryStage.Active
            && journal.TransactionId == challenge.TransactionId
            && journal.Applied.WfpSessionKey == challenge.WfpSessionKey;
    }

    private IpcDispatchResult CoordinatorResult(CoordinatorCommandResult result)
    {
        return Result(
            result.Accepted
                ? CommandResultCode.Accepted
                : result.Reason == PolicyReasonCode.StaleOutageCommand
                    ? CommandResultCode.StaleOutage
                    : CommandResultCode.Rejected,
            $"policy.{result.Reason}");
    }

    private IpcDispatchResult Result(CommandResultCode code, string reasonCode)
    {
        return new IpcDispatchResult(code, reasonCode, _status.GetCurrent());
    }

    private void RecordAcceptedCommand(
        ClientCommand command,
        IpcDispatchResult result)
    {
        if (result.Code != CommandResultCode.Accepted
            || command.Kind is ClientCommandKind.GetStatus
                or ClientCommandKind.Heartbeat
                or ClientCommandKind.RefreshObservation
                or ClientCommandKind.ValidateSettings
                or ClientCommandKind.RunLeakSelfTest
            || _leaseManager?.TryGetActive(command.LeaseId, out var lease) != true
            || lease is null)
        {
            return;
        }

        _formalEvidence.RecordAcceptedIpcCommand(command, lease, result);
    }

    private static bool RequiresFreshStatus(ClientCommandKind kind)
    {
        return kind is ClientCommandKind.AuthorizeCampusForCurrentOutage
            or ClientCommandKind.RequestCampusOverrideRiskChallenge
            or ClientCommandKind.ContinueBlocking
            or ClientCommandKind.ReopenBlockedStatePrompt
            or ClientCommandKind.RevokeCampusOverride
            or ClientCommandKind.SaveSettings
            or ClientCommandKind.RunLeakSelfTest
            or ClientCommandKind.ExitAndRestore;
    }

    private sealed record CampusOverrideRiskChallenge(
        Guid ChallengeId,
        Guid LeaseId,
        OutageId OutageId,
        Guid TransactionId,
        Guid WfpSessionKey,
        long Generation,
        DateTimeOffset CreatedAt,
        DateTimeOffset ExpiresAt);
}
