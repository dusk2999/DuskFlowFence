using DuskFlowFence.Ipc;

namespace DuskFlowFence.Service.Coordination;

public sealed class UiLeaseRecoveryMonitor
{
    private readonly ServiceLeaseManager _leaseManager;
    private readonly IProtectionSessionController _sessionController;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _pollInterval;
    private readonly Runtime.IFormalEvidenceRecorder _formalEvidence;

    public UiLeaseRecoveryMonitor(
        ServiceLeaseManager leaseManager,
        IProtectionSessionController sessionController,
        TimeProvider timeProvider,
        TimeSpan pollInterval)
        : this(
            leaseManager,
            sessionController,
            timeProvider,
            pollInterval,
            Runtime.NullFormalEvidenceRecorder.Instance)
    {
    }

    public UiLeaseRecoveryMonitor(
        ServiceLeaseManager leaseManager,
        IProtectionSessionController sessionController,
        TimeProvider timeProvider,
        TimeSpan pollInterval,
        Runtime.IFormalEvidenceRecorder formalEvidence)
    {
        _leaseManager = leaseManager ?? throw new ArgumentNullException(nameof(leaseManager));
        _sessionController = sessionController
            ?? throw new ArgumentNullException(nameof(sessionController));
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        _formalEvidence = formalEvidence
            ?? throw new ArgumentNullException(nameof(formalEvidence));
        if (pollInterval < TimeSpan.FromMilliseconds(100)
            || pollInterval > TimeSpan.FromSeconds(2))
        {
            throw new ArgumentOutOfRangeException(nameof(pollInterval));
        }

        _pollInterval = pollInterval;
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        var recoveryPending = false;
        ServiceLeaseSnapshot? expiredLease = null;
        while (!cancellationToken.IsCancellationRequested)
        {
            if (!recoveryPending
                && _leaseManager.TryTakeExpired(out expiredLease))
            {
                recoveryPending = true;
                if (expiredLease is not null)
                {
                    _formalEvidence.RecordRecovery(
                        FormalRecoveryTriggerKind.LeaseExpired,
                        expiredLease,
                        completed: false);
                }
            }

            if (recoveryPending)
            {
                try
                {
                    var result = await _sessionController.ExitAndRestoreAsync(cancellationToken)
                        .ConfigureAwait(false);
                    if (!result.Accepted
                        || result.State is not (
                            DuskFlowFence.Domain.ProtectionState.Idle
                            or DuskFlowFence.Domain.ProtectionState.Observing))
                    {
                        throw new InvalidOperationException(
                            "Expired UI lease recovery was not acknowledged as restored.");
                    }

                    _leaseManager.CompleteExpiredLeaseRecovery();
                    if (expiredLease is not null)
                    {
                        _formalEvidence.RecordRecovery(
                            FormalRecoveryTriggerKind.LeaseExpired,
                            expiredLease,
                            completed: true);
                    }
                    expiredLease = null;
                    recoveryPending = false;
                }
                catch (Exception) when (!cancellationToken.IsCancellationRequested)
                {
                    // The durable journal remains authoritative. Retry until recovery
                    // completes instead of dropping an expired-lease event.
                }
            }

            await Task.Delay(
                _pollInterval,
                _timeProvider,
                cancellationToken).ConfigureAwait(false);
        }
    }
}
