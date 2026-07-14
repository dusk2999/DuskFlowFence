using DuskFlowFence.Domain;
using DuskFlowFence.Service.Coordination;

namespace DuskFlowFence.Service;

internal enum WorkerStopRecoveryPath
{
    Coordinator,
    DirectAfterCoordinatorStopped,
}

internal sealed record WorkerStopRecoveryTimeouts(
    TimeSpan CoordinatorExit,
    TimeSpan CoordinatorStop,
    TimeSpan DirectRecovery)
{
    public static WorkerStopRecoveryTimeouts Default { get; } = new(
        TimeSpan.FromSeconds(30),
        TimeSpan.FromSeconds(30),
        TimeSpan.FromSeconds(30));

    public void Validate()
    {
        ValidateTimeout(CoordinatorExit, nameof(CoordinatorExit));
        ValidateTimeout(CoordinatorStop, nameof(CoordinatorStop));
        ValidateTimeout(DirectRecovery, nameof(DirectRecovery));
    }

    private static void ValidateTimeout(TimeSpan timeout, string parameterName)
    {
        if (timeout <= TimeSpan.Zero || timeout > TimeSpan.FromMilliseconds(uint.MaxValue - 1))
        {
            throw new ArgumentOutOfRangeException(
                parameterName,
                timeout,
                "A stop-recovery timeout must be positive and supported by CancellationTokenSource.");
        }
    }
}

internal static class WorkerStopRecoverySequence
{
    public static async Task<WorkerStopRecoveryPath> RunAsync(
        Task coordinatorTask,
        Func<CancellationToken, ValueTask<CoordinatorCommandResult>> exitAndRestore,
        Func<CancellationToken, ValueTask> recoverUnfinishedSession,
        Action stopRuntime,
        WorkerStopRecoveryTimeouts? timeouts = null)
    {
        ArgumentNullException.ThrowIfNull(coordinatorTask);
        ArgumentNullException.ThrowIfNull(exitAndRestore);
        ArgumentNullException.ThrowIfNull(recoverUnfinishedSession);
        ArgumentNullException.ThrowIfNull(stopRuntime);

        timeouts ??= WorkerStopRecoveryTimeouts.Default;
        timeouts.Validate();

        Exception? coordinatorExitFailure = null;
        if (!coordinatorTask.IsCompleted)
        {
            using var exitTimeout = new CancellationTokenSource(timeouts.CoordinatorExit);
            try
            {
                var result = await exitAndRestore(exitTimeout.Token).ConfigureAwait(false);
                if (!result.Accepted
                    || result.State is not (
                        ProtectionState.Idle or ProtectionState.Observing))
                {
                    throw new InvalidOperationException(
                        $"The coordinator acknowledged service exit without reaching the idle baseline state (accepted={result.Accepted}, state={result.State}).");
                }

                return WorkerStopRecoveryPath.Coordinator;
            }
            catch (OperationCanceledException exception)
                when (exitTimeout.IsCancellationRequested)
            {
                coordinatorExitFailure = new TimeoutException(
                    "The coordinator did not complete exit recovery before its timeout.",
                    exception);
            }
            catch (Exception exception) when (IsRecoverable(exception))
            {
                coordinatorExitFailure = exception;
            }
        }
        else
        {
            coordinatorExitFailure = new InvalidOperationException(
                "The coordinator stopped before it could accept the exit-recovery command.");
        }

        Exception? stopFailure = null;
        try
        {
            stopRuntime();
        }
        catch (Exception exception) when (IsRecoverable(exception))
        {
            stopFailure = exception;
        }

        using (var stopTimeout = new CancellationTokenSource(timeouts.CoordinatorStop))
        {
            try
            {
                await coordinatorTask.WaitAsync(stopTimeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException exception)
                when (stopTimeout.IsCancellationRequested && !coordinatorTask.IsCompleted)
            {
                throw new TimeoutException(
                    "The coordinator did not stop, so direct recovery was not started concurrently.",
                    CombineFailures(coordinatorExitFailure, stopFailure, exception));
            }
            catch (Exception exception) when (IsRecoverable(exception))
            {
                // A faulted or cancelled coordinator is still fully stopped.  Its
                // failure is retained only if the subsequent direct recovery fails.
                stopFailure = CombineFailures(stopFailure, exception);
            }
        }

        using var directRecoveryTimeout = new CancellationTokenSource(
            timeouts.DirectRecovery);
        try
        {
            await recoverUnfinishedSession(directRecoveryTimeout.Token)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException exception)
            when (directRecoveryTimeout.IsCancellationRequested)
        {
            throw new TimeoutException(
                "Direct stop recovery did not complete before its independent timeout.",
                CombineFailures(
                    coordinatorExitFailure,
                    stopFailure,
                    exception));
        }
        catch (Exception exception) when (IsRecoverable(exception))
        {
            throw new InvalidOperationException(
                "Direct stop recovery failed after the coordinator had stopped.",
                CombineFailures(
                    coordinatorExitFailure,
                    stopFailure,
                    exception));
        }

        return WorkerStopRecoveryPath.DirectAfterCoordinatorStopped;
    }

    private static bool IsRecoverable(Exception exception) =>
        exception is not OutOfMemoryException
        && exception is not StackOverflowException;

    private static Exception CombineFailures(params Exception?[] failures)
    {
        var retained = failures.Where(static failure => failure is not null)
            .Cast<Exception>()
            .ToArray();
        return retained.Length switch
        {
            0 => new InvalidOperationException("Stop recovery failed without a recorded cause."),
            1 => retained[0],
            _ => new AggregateException(retained),
        };
    }
}
