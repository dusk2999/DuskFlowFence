using System.Threading.Channels;
using DuskFlowFence.Domain;
using DuskFlowFence.Network.Abstractions.Wfp;

namespace DuskFlowFence.Service.Coordination;

public sealed class ProtectionCoordinator : IProtectionSessionController
{
    private readonly IProtectionFactsSource _factsSource;
    private readonly IProtectionActionExecutor _actionExecutor;
    private readonly IPolicyNotificationSink _notificationSink;
    private readonly Func<PolicySettings> _policySettingsProvider;
    private readonly Channel<CoordinatorSignal> _signals;
    private PolicyContext _context = PolicyContext.Initial;
    private long _generation;
    private int _observationPending;
    private long _environmentEpoch;
    private long _runtimeReconfigurationEpoch;
    private long _emergencyAppliedEnvironmentEpoch;
    private Exception? _environmentEmergencyFailure;
    private int _suspensionRequested;
    private readonly List<CoordinatorSignal> _deferredDuringSuspend = [];
    private bool _protectionSessionRequested;
    private int _runStarted;

    public ProtectionCoordinator(
        IProtectionFactsSource factsSource,
        IProtectionActionExecutor actionExecutor,
        IPolicyNotificationSink notificationSink,
        PolicySettings policySettings)
        : this(
            factsSource,
            actionExecutor,
            notificationSink,
            () => policySettings)
    {
    }

    public ProtectionCoordinator(
        IProtectionFactsSource factsSource,
        IProtectionActionExecutor actionExecutor,
        IPolicyNotificationSink notificationSink,
        Func<PolicySettings> policySettingsProvider)
    {
        _factsSource = factsSource ?? throw new ArgumentNullException(nameof(factsSource));
        _actionExecutor = actionExecutor ?? throw new ArgumentNullException(nameof(actionExecutor));
        _notificationSink = notificationSink ?? throw new ArgumentNullException(nameof(notificationSink));
        _policySettingsProvider = policySettingsProvider
            ?? throw new ArgumentNullException(nameof(policySettingsProvider));
        _signals = Channel.CreateUnbounded<CoordinatorSignal>(
            new UnboundedChannelOptions
            {
                AllowSynchronousContinuations = false,
                SingleReader = true,
                SingleWriter = false,
            });
    }

    public PolicyContext CurrentContext => Volatile.Read(ref _context);

    public bool ProtectionSessionRequested => Volatile.Read(
        ref _protectionSessionRequested);

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref _runStarted, 1) != 0)
        {
            throw new InvalidOperationException(
                "The protection coordinator can only have one active reader.");
        }

        try
        {
            QueueObservation();

            await foreach (var signal in _signals.Reader.ReadAllAsync(cancellationToken)
                               .ConfigureAwait(false))
            {
                if (signal.Kind == CoordinatorSignalKind.ObservationChanged)
                {
                    Interlocked.Exchange(ref _observationPending, 0);
                }

                await ProcessSignalAsync(signal, cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            _signals.Writer.TryComplete();
        }
    }

    public void QueueObservation()
    {
        if (Interlocked.Exchange(ref _observationPending, 1) != 0)
        {
            return;
        }

        if (!_signals.Writer.TryWrite(CoordinatorSignal.Observation()))
        {
            Interlocked.Exchange(ref _observationPending, 0);
        }
    }

    public void QueueRuntimeReconciliation()
    {
        Interlocked.Increment(ref _runtimeReconfigurationEpoch);
        QueueObservation();
    }

    public ValueTask<CoordinatorCommandResult> ProcessNetworkChangeAsync(
        CancellationToken cancellationToken = default)
    {
        // Epoch invalidation is atomic and happens before the FIFO write.  An
        // in-flight WFP commit guard observes it immediately; the single reader
        // installs the emergency guard at the next action boundary.
        var environmentEpoch = Interlocked.Increment(ref _environmentEpoch);
        Interlocked.Increment(ref _runtimeReconfigurationEpoch);
        return EnqueueCommandAsync(
            CoordinatorSignal.NetworkChanged(environmentEpoch),
            cancellationToken);
    }

    public async ValueTask ProcessSystemSuspendAsync(
        CancellationToken cancellationToken = default)
    {
        Interlocked.Exchange(ref _suspensionRequested, 1);
        var environmentEpoch = Interlocked.Increment(ref _environmentEpoch);
        var signal = CoordinatorSignal.SystemSuspending(environmentEpoch);
        await _signals.Writer.WriteAsync(signal, cancellationToken).ConfigureAwait(false);
        _ = await signal.BarrierCompletion!.Task.WaitAsync(cancellationToken)
            .ConfigureAwait(false);
    }

    public async ValueTask ProcessSystemResumeAsync(
        CancellationToken cancellationToken = default)
    {
        Interlocked.Exchange(ref _suspensionRequested, 0);
        var environmentEpoch = Interlocked.Increment(ref _environmentEpoch);
        Interlocked.Increment(ref _runtimeReconfigurationEpoch);
        var signal = CoordinatorSignal.SystemResuming(environmentEpoch);
        await _signals.Writer.WriteAsync(signal, cancellationToken).ConfigureAwait(false);
        _ = await signal.BarrierCompletion!.Task.WaitAsync(cancellationToken)
            .ConfigureAwait(false);
    }

    public ValueTask<CoordinatorCommandResult> StartProtectionAsync(
        CancellationToken cancellationToken = default)
    {
        return EnqueueCommandAsync(
            CoordinatorSignal.StartProtection(),
            cancellationToken);
    }

    public ValueTask<CoordinatorCommandResult> ApplyPolicyCommandAsync(
        PolicyCommand command,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(command);
        if (command.Kind == PolicyCommandKind.None)
        {
            throw new ArgumentException(
                "An explicit UI command cannot use PolicyCommandKind.None.",
                nameof(command));
        }

        return EnqueueCommandAsync(
            CoordinatorSignal.PolicyCommand(command),
            cancellationToken);
    }

    public ValueTask<CoordinatorCommandResult> ExitAndRestoreAsync(
        CancellationToken cancellationToken = default)
    {
        return EnqueueCommandAsync(
            CoordinatorSignal.ExitAndRestore(),
            cancellationToken);
    }

    private async ValueTask<CoordinatorCommandResult> EnqueueCommandAsync(
        CoordinatorSignal signal,
        CancellationToken cancellationToken)
    {
        await _signals.Writer.WriteAsync(signal, cancellationToken).ConfigureAwait(false);
        return await signal.Completion!.Task.WaitAsync(cancellationToken)
            .ConfigureAwait(false);
    }

    private async ValueTask ProcessSignalAsync(
        CoordinatorSignal signal,
        CancellationToken cancellationToken)
    {
        try
        {
            await ApplyPendingEnvironmentEmergencyAsync(cancellationToken)
                .ConfigureAwait(false);
            if (ShouldDeferDuringSuspend(signal))
            {
                DeferDuringSuspend(signal);
                return;
            }

            var policyCommand = PolicyCommand.None;
            switch (signal.Kind)
            {
                case CoordinatorSignalKind.ObservationChanged:
                    break;
                case CoordinatorSignalKind.NetworkChanged:
                    ThrowIfEnvironmentEmergencyFailed();
                    break;
                case CoordinatorSignalKind.SystemSuspending:
                    ThrowIfEnvironmentEmergencyFailed();
                    signal.BarrierCompletion!.TrySetResult(true);
                    return;
                case CoordinatorSignalKind.SystemResuming:
                    ReleaseDeferredSignalsAfterResume();
                    signal.BarrierCompletion!.TrySetResult(true);
                    return;
                case CoordinatorSignalKind.StartProtection:
                    _protectionSessionRequested = true;
                    break;
                case CoordinatorSignalKind.PolicyCommand:
                    policyCommand = signal.Command
                        ?? throw new InvalidOperationException(
                            "A policy command signal did not contain a command.");
                    break;
                case CoordinatorSignalKind.ExitAndRestore:
                    _protectionSessionRequested = false;
                    break;
                default:
                    throw new InvalidOperationException(
                        "An unknown coordinator signal was rejected.");
            }

            var snapshot = await EvaluateAndExecuteAsync(
                policyCommand,
                cancellationToken).ConfigureAwait(false);
            if (signal.Kind == CoordinatorSignalKind.ExitAndRestore)
            {
                snapshot = await CompleteRecoveryAsync(snapshot, cancellationToken)
                    .ConfigureAwait(false);
            }

            signal.Completion?.TrySetResult(ToCommandResult(snapshot));
        }
        catch (EnvironmentEpochSupersededException)
        {
            RequeueSupersededSignal(signal);
        }
        catch (OperationCanceledException exception)
            when (!cancellationToken.IsCancellationRequested)
        {
            await HandleSignalFailureAsync(signal, exception, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            await HandleSignalFailureAsync(signal, exception, cancellationToken)
                .ConfigureAwait(false);
        }
    }

    private async ValueTask HandleSignalFailureAsync(
        CoordinatorSignal signal,
        Exception exception,
        CancellationToken cancellationToken)
    {
        var reasonCode = exception is ProtectionCoordinatorException coordinator
            ? coordinator.ReasonCode
            : "coordinator.unhandled-failure";
        await FailClosedAsync(reasonCode, cancellationToken).ConfigureAwait(false);
        signal.Completion?.TrySetException(new ProtectionCoordinatorException(
            reasonCode,
            "The protection command failed closed.",
            exception));
        signal.BarrierCompletion?.TrySetException(new ProtectionCoordinatorException(
            reasonCode,
            "The protection barrier failed closed.",
            exception));
    }

    private async ValueTask<PolicySnapshot> CompleteRecoveryAsync(
        PolicySnapshot snapshot,
        CancellationToken cancellationToken)
    {
        const int maximumRecoveryEvaluations = 4;
        for (var attempt = 0;
             attempt < maximumRecoveryEvaluations
             && snapshot.State == ProtectionState.Recovering;
             attempt++)
        {
            snapshot = await EvaluateAndExecuteAsync(
                PolicyCommand.None,
                cancellationToken).ConfigureAwait(false);
        }

        if (snapshot.State is not (ProtectionState.Idle or ProtectionState.Observing))
        {
            throw new ProtectionCoordinatorException(
                "recovery.did-not-complete",
                "Exit was not acknowledged because baseline recovery did not complete.");
        }

        return snapshot;
    }

    private async ValueTask<PolicySnapshot> EvaluateAndExecuteAsync(
        PolicyCommand command,
        CancellationToken cancellationToken)
    {
        await ApplyPendingEnvironmentEmergencyAsync(cancellationToken)
            .ConfigureAwait(false);
        var expectedEnvironmentEpoch = Volatile.Read(ref _environmentEpoch);
        if (Volatile.Read(ref _suspensionRequested) != 0)
        {
            throw new EnvironmentEpochSupersededException(
                expectedEnvironmentEpoch,
                expectedEnvironmentEpoch);
        }

        var commitGuard = new WfpTransactionCommitGuard(
            () => Volatile.Read(ref _environmentEpoch) == expectedEnvironmentEpoch
                && Volatile.Read(ref _suspensionRequested) == 0,
            $"environment epoch {expectedEnvironmentEpoch} was superseded");
        var generation = checked(++_generation);
        var facts = await _factsSource.CaptureAsync(
            generation,
            _protectionSessionRequested,
            cancellationToken).ConfigureAwait(false);
        facts = facts with
        {
            RuntimeReconfigurationEpoch = Volatile.Read(
                ref _runtimeReconfigurationEpoch),
        };
        if (facts.Generation != generation
            || facts.ProtectionSessionRequested != _protectionSessionRequested)
        {
            throw new ProtectionCoordinatorException(
                "facts.identity-mismatch",
                "The facts source returned a mismatched generation or session intent.");
        }

        await EnsureEnvironmentCurrentAtActionBoundaryAsync(
            expectedEnvironmentEpoch,
            cancellationToken).ConfigureAwait(false);

        var evaluation = PolicyEngine.Evaluate(new PolicyEvaluationRequest(
            facts,
            _context,
            _policySettingsProvider()
                ?? throw new ProtectionCoordinatorException(
                    "policy.settings-unavailable",
                    "The policy settings provider returned no settings."),
            command));
        var snapshot = evaluation.Snapshot;
        var violations = PolicyInvariantValidator.Validate(snapshot);
        if (!violations.IsEmpty)
        {
            throw new ProtectionCoordinatorException(
                "policy.invariant-violation",
                "The policy engine returned a snapshot that violated a safety invariant.");
        }

        ValidateActionOrder(snapshot);
        foreach (var action in snapshot.Actions)
        {
            await EnsureEnvironmentCurrentAtActionBoundaryAsync(
                expectedEnvironmentEpoch,
                cancellationToken).ConfigureAwait(false);
            try
            {
                await ExecuteActionAsync(
                    snapshot,
                    action,
                    commitGuard,
                    cancellationToken).ConfigureAwait(false);
            }
            catch (WfpTransactionCommitRejectedException)
            {
                await EnsureEnvironmentCurrentAtActionBoundaryAsync(
                    expectedEnvironmentEpoch,
                    cancellationToken).ConfigureAwait(false);
                throw;
            }

            await EnsureEnvironmentCurrentAtActionBoundaryAsync(
                expectedEnvironmentEpoch,
                cancellationToken).ConfigureAwait(false);
        }

        await EnsureEnvironmentCurrentAtActionBoundaryAsync(
            expectedEnvironmentEpoch,
            cancellationToken).ConfigureAwait(false);
        Volatile.Write(ref _context, evaluation.NextContext);
        return snapshot;
    }

    private async ValueTask ExecuteActionAsync(
        PolicySnapshot snapshot,
        PolicyAction action,
        WfpTransactionCommitGuard commitGuard,
        CancellationToken cancellationToken)
    {
        switch (action.Kind)
        {
            case PolicyActionKind.PublishStatus:
                await _notificationSink.PublishStatusAsync(snapshot, cancellationToken)
                    .ConfigureAwait(false);
                break;
            case PolicyActionKind.ShowMobileOutagePrompt:
                await _notificationSink.PublishPromptRequiredAsync(snapshot, cancellationToken)
                    .ConfigureAwait(false);
                break;
            case PolicyActionKind.ShowUnknownInterfacePrompt:
                await _notificationSink.PublishUnknownInterfacePromptAsync(
                    snapshot,
                    cancellationToken).ConfigureAwait(false);
                break;
            default:
                await _actionExecutor.ExecuteAsync(
                    snapshot,
                    action,
                    commitGuard,
                    cancellationToken)
                    .ConfigureAwait(false);
                break;
        }
    }

    private async ValueTask FailClosedAsync(
        string reasonCode,
        CancellationToken cancellationToken)
    {
        var emergencyGuardInstalled = false;
        try
        {
            await _actionExecutor.EmergencyTightenAsync(
                Math.Max(1, _generation),
                reasonCode,
                cancellationToken).ConfigureAwait(false);
            emergencyGuardInstalled = true;
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            // The existing WFP session may still contain a permissive campus-override
            // generation. Do not depend on the failed WFP path again: quiesce the
            // supervised core and exact managed helpers while retaining the durable
            // recovery journal for the next service recovery pass.
        }

        if (!emergencyGuardInstalled)
        {
            try
            {
                await _actionExecutor.EmergencyStopManagedTrafficAsync(
                    reasonCode,
                    cancellationToken).ConfigureAwait(false);
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                // There is no permissive fallback. The stop implementation attempts
                // every independently verified identity before surfacing failure; a
                // durable recovery journal and service restart remain available.
            }
        }

        try
        {
            await _notificationSink.PublishFailureAsync(
                Math.Max(1, _generation),
                reasonCode,
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            // UI delivery is best-effort and must never replace the fail-closed action.
        }
    }

    private static void ValidateActionOrder(PolicySnapshot snapshot)
    {
        var previous = int.MinValue;
        foreach (var action in snapshot.Actions)
        {
            if (action.Sequence <= previous)
            {
                throw new ProtectionCoordinatorException(
                    "policy.action-order-invalid",
                    "Policy actions must be strictly ordered by sequence.");
            }

            previous = action.Sequence;
        }

        var notifyIndex = -1;
        for (var index = 0; index < snapshot.Actions.Length; index++)
        {
            if (snapshot.Actions[index].Phase == PolicyActionPhase.Notify)
            {
                notifyIndex = index;
                break;
            }
        }
        if (notifyIndex >= 0
            && snapshot.Actions.Skip(notifyIndex).Any(
                static action => action.Phase != PolicyActionPhase.Notify))
        {
            throw new ProtectionCoordinatorException(
                "policy.notification-order-invalid",
                "Notifications cannot precede network mutations.");
        }
    }

    private static CoordinatorCommandResult ToCommandResult(PolicySnapshot snapshot)
    {
        var rejected = snapshot.Reasons.Contains(PolicyReasonCode.StaleOutageCommand)
            || snapshot.Reasons.Contains(PolicyReasonCode.PromptAlreadyHandled);
        return new CoordinatorCommandResult(
            !rejected,
            snapshot.Generation,
            snapshot.State,
            snapshot.PrimaryReason,
            snapshot.ActiveOutageId);
    }

    private enum CoordinatorSignalKind
    {
        ObservationChanged,
        NetworkChanged,
        SystemSuspending,
        SystemResuming,
        StartProtection,
        PolicyCommand,
        ExitAndRestore,
    }

    private sealed record CoordinatorSignal(
        CoordinatorSignalKind Kind,
        long EnvironmentEpoch,
        PolicyCommand? Command,
        TaskCompletionSource<CoordinatorCommandResult>? Completion,
        TaskCompletionSource<bool>? BarrierCompletion)
    {
        public static CoordinatorSignal Observation() => new(
            CoordinatorSignalKind.ObservationChanged,
            EnvironmentEpoch: 0,
            null,
            null,
            null);

        public static CoordinatorSignal NetworkChanged(long environmentEpoch) => WithCompletion(
            CoordinatorSignalKind.NetworkChanged,
            null,
            environmentEpoch);

        public static CoordinatorSignal SystemSuspending(long environmentEpoch) => new(
            CoordinatorSignalKind.SystemSuspending,
            environmentEpoch,
            null,
            null,
            new TaskCompletionSource<bool>(
                TaskCreationOptions.RunContinuationsAsynchronously));

        public static CoordinatorSignal SystemResuming(long environmentEpoch) => new(
            CoordinatorSignalKind.SystemResuming,
            environmentEpoch,
            null,
            null,
            new TaskCompletionSource<bool>(
                TaskCreationOptions.RunContinuationsAsynchronously));

        public static CoordinatorSignal StartProtection() => WithCompletion(
            CoordinatorSignalKind.StartProtection,
            null,
            environmentEpoch: 0);

        public static CoordinatorSignal PolicyCommand(PolicyCommand command) =>
            WithCompletion(
                CoordinatorSignalKind.PolicyCommand,
                command,
                environmentEpoch: 0);

        public static CoordinatorSignal ExitAndRestore() => WithCompletion(
            CoordinatorSignalKind.ExitAndRestore,
            null,
            environmentEpoch: 0);

        private static CoordinatorSignal WithCompletion(
            CoordinatorSignalKind kind,
            PolicyCommand? command,
            long environmentEpoch)
        {
            return new CoordinatorSignal(
                kind,
                environmentEpoch,
                command,
                new TaskCompletionSource<CoordinatorCommandResult>(
                    TaskCreationOptions.RunContinuationsAsynchronously),
                null);
        }
    }

    private async ValueTask ApplyPendingEnvironmentEmergencyAsync(
        CancellationToken cancellationToken)
    {
        var currentEpoch = Volatile.Read(ref _environmentEpoch);
        if (currentEpoch <= Volatile.Read(ref _emergencyAppliedEnvironmentEpoch))
        {
            return;
        }

        if (!_protectionSessionRequested)
        {
            Volatile.Write(ref _emergencyAppliedEnvironmentEpoch, currentEpoch);
            return;
        }

        var emergencyGeneration = checked(++_generation);
        try
        {
            await _actionExecutor.EmergencyTightenAsync(
                emergencyGeneration,
                Volatile.Read(ref _suspensionRequested) != 0
                    ? "system.suspending"
                    : "network.topology-changing",
                cancellationToken).ConfigureAwait(false);
            // The emergency plan is interface-independent.  One successful
            // installation therefore covers every epoch observed while it ran.
            Volatile.Write(
                ref _emergencyAppliedEnvironmentEpoch,
                Volatile.Read(ref _environmentEpoch));
        }
        catch (Exception exception) when (
            exception is not OperationCanceledException
            || !cancellationToken.IsCancellationRequested)
        {
            _environmentEmergencyFailure ??= exception;
            Volatile.Write(ref _emergencyAppliedEnvironmentEpoch, currentEpoch);
            throw;
        }
    }

    private async ValueTask EnsureEnvironmentCurrentAtActionBoundaryAsync(
        long expectedEnvironmentEpoch,
        CancellationToken cancellationToken)
    {
        await ApplyPendingEnvironmentEmergencyAsync(cancellationToken)
            .ConfigureAwait(false);
        var actualEnvironmentEpoch = Volatile.Read(ref _environmentEpoch);
        if (actualEnvironmentEpoch == expectedEnvironmentEpoch
            && Volatile.Read(ref _suspensionRequested) == 0)
        {
            return;
        }

        // Close the race where the epoch changed immediately after the first
        // emergency check but before the comparison above.
        await ApplyPendingEnvironmentEmergencyAsync(cancellationToken)
            .ConfigureAwait(false);
        throw new EnvironmentEpochSupersededException(
            expectedEnvironmentEpoch,
            actualEnvironmentEpoch);
    }

    private bool ShouldDeferDuringSuspend(CoordinatorSignal signal) =>
        Volatile.Read(ref _suspensionRequested) != 0
        && signal.Kind is not (
            CoordinatorSignalKind.SystemSuspending or
            CoordinatorSignalKind.SystemResuming);

    private void DeferDuringSuspend(CoordinatorSignal signal)
    {
        if (signal.Kind != CoordinatorSignalKind.ObservationChanged)
        {
            _deferredDuringSuspend.Add(signal);
        }
    }

    private void ReleaseDeferredSignalsAfterResume()
    {
        var deferred = _deferredDuringSuspend.ToArray();
        _deferredDuringSuspend.Clear();
        foreach (var signal in deferred)
        {
            if (!_signals.Writer.TryWrite(signal))
            {
                CompleteSignalAsUnavailable(signal);
            }
        }

        QueueObservation();
    }

    private void RequeueSupersededSignal(CoordinatorSignal signal)
    {
        if (Volatile.Read(ref _suspensionRequested) != 0)
        {
            DeferDuringSuspend(signal);
            return;
        }

        if (signal.Kind != CoordinatorSignalKind.ObservationChanged
            && !_signals.Writer.TryWrite(signal))
        {
            CompleteSignalAsUnavailable(signal);
        }
    }

    private static void CompleteSignalAsUnavailable(CoordinatorSignal signal)
    {
        var exception = new ProtectionCoordinatorException(
            "coordinator.signal-requeue-failed",
            "A superseded coordinator signal could not be requeued.");
        signal.Completion?.TrySetException(exception);
        signal.BarrierCompletion?.TrySetException(exception);
    }

    private void ThrowIfEnvironmentEmergencyFailed()
    {
        if (_environmentEmergencyFailure is { } emergencyFailure)
        {
            throw new ProtectionCoordinatorException(
                "environment.emergency-guard-failed",
                "The environment changed but its emergency guard failed.",
                emergencyFailure);
        }
    }

    private sealed class EnvironmentEpochSupersededException : Exception
    {
        public EnvironmentEpochSupersededException(long expectedEpoch, long actualEpoch)
            : base($"Environment epoch {expectedEpoch} was superseded by {actualEpoch}.")
        {
        }
    }
}
