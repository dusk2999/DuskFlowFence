using DuskFlowFence.Ipc;

namespace DuskFlowFence.Service.Runtime;

/// <summary>
/// Executes release-harness commands from the administrator-only protected
/// ProgramData mailbox. A malformed or failed evidence request is isolated
/// from normal protection and recovery; it can only make formal evidence fail.
/// </summary>
public sealed class FormalEvidenceCommandMonitor
{
    private readonly IFormalEvidenceRecorder _recorder;
    private readonly IFormalLeakSelfTestRunner _selfTest;
    private readonly ServiceStatusStore _status;
    private readonly TimeProvider _timeProvider;

    public FormalEvidenceCommandMonitor(
        IFormalEvidenceRecorder recorder,
        IFormalLeakSelfTestRunner selfTest,
        ServiceStatusStore status,
        TimeProvider timeProvider)
    {
        _recorder = recorder ?? throw new ArgumentNullException(nameof(recorder));
        _selfTest = selfTest ?? throw new ArgumentNullException(nameof(selfTest));
        _status = status ?? throw new ArgumentNullException(nameof(status));
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                var envelope = _recorder.CurrentRequestEnvelope;
                if (envelope is not null)
                {
                    var acceptance = _recorder.TryAcceptCommand(
                        envelope,
                        out var receipt);
                    if (acceptance == FormalEvidenceCommandAcceptance.Accepted
                        && receipt is not null
                        && envelope.Request.Command == FormalEvidenceCommandKind.Probe)
                    {
                        var result = await _selfTest.RunFormalAsync(
                            envelope,
                            receipt,
                            cancellationToken).ConfigureAwait(false);
                        _status.SetLeakSelfTest(result);
                    }
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException
                && exception is not StackOverflowException)
            {
                // Evidence collection is deliberately non-authoritative for
                // protection/recovery. The absence of the requested receipt
                // makes promotion fail without widening network policy.
            }

            await Task.Delay(
                TimeSpan.FromMilliseconds(100),
                _timeProvider,
                cancellationToken).ConfigureAwait(false);
        }
    }
}
