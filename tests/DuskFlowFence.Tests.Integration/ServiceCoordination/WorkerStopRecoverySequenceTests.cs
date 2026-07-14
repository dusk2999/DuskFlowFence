using DuskFlowFence.Domain;
using DuskFlowFence.Service;
using DuskFlowFence.Service.Coordination;

namespace DuskFlowFence.Tests.Integration.ServiceCoordination;

[TestClass]
public sealed class WorkerStopRecoverySequenceTests
{
    private static readonly WorkerStopRecoveryTimeouts TestTimeouts = new(
        TimeSpan.FromSeconds(2),
        TimeSpan.FromSeconds(2),
        TimeSpan.FromSeconds(2));

    [TestMethod]
    public async Task ActiveCoordinatorSerializesExitWithoutDirectRecovery()
    {
        var coordinator = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var stopCount = 0;
        var directRecoveryCount = 0;

        var path = await WorkerStopRecoverySequence.RunAsync(
            coordinator.Task,
            _ => ValueTask.FromResult(IdleResult()),
            _ =>
            {
                Interlocked.Increment(ref directRecoveryCount);
                return ValueTask.CompletedTask;
            },
            () => Interlocked.Increment(ref stopCount),
            TestTimeouts);

        Assert.AreEqual(WorkerStopRecoveryPath.Coordinator, path);
        Assert.AreEqual(0, stopCount);
        Assert.AreEqual(0, directRecoveryCount);
    }

    [TestMethod]
    public async Task CoordinatorEndingDuringExitHandoffStopsBeforeDirectRecovery()
    {
        var coordinator = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var exitEntered = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseExit = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var stopCount = 0;
        var directRecoveryCount = 0;

        var recovery = WorkerStopRecoverySequence.RunAsync(
            coordinator.Task,
            async _ =>
            {
                exitEntered.SetResult();
                await releaseExit.Task.ConfigureAwait(false);
                throw new IOException("coordinator channel closed");
            },
            _ =>
            {
                Assert.IsTrue(
                    coordinator.Task.IsCompleted,
                    "Direct recovery started before the coordinator stopped.");
                Interlocked.Increment(ref directRecoveryCount);
                return ValueTask.CompletedTask;
            },
            () => Interlocked.Increment(ref stopCount),
            TestTimeouts);

        await exitEntered.Task;
        coordinator.SetResult();
        releaseExit.SetResult();

        var path = await recovery;

        Assert.AreEqual(
            WorkerStopRecoveryPath.DirectAfterCoordinatorStopped,
            path);
        Assert.AreEqual(1, stopCount);
        Assert.AreEqual(1, directRecoveryCount);
    }

    [TestMethod]
    public async Task ExitFailureCancelsAndWaitsForCoordinatorBeforeDirectRecovery()
    {
        var coordinator = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var stopCount = 0;
        var directRecoveryCount = 0;

        var path = await WorkerStopRecoverySequence.RunAsync(
            coordinator.Task,
            _ => ValueTask.FromException<CoordinatorCommandResult>(
                new IOException("exit command failed")),
            _ =>
            {
                Assert.IsTrue(
                    coordinator.Task.IsCompleted,
                    "Direct recovery raced the active coordinator.");
                Interlocked.Increment(ref directRecoveryCount);
                return ValueTask.CompletedTask;
            },
            () =>
            {
                Interlocked.Increment(ref stopCount);
                coordinator.TrySetCanceled();
            },
            TestTimeouts);

        Assert.AreEqual(
            WorkerStopRecoveryPath.DirectAfterCoordinatorStopped,
            path);
        Assert.AreEqual(1, stopCount);
        Assert.AreEqual(1, directRecoveryCount);
    }

    [TestMethod]
    public async Task ExitFailureWaitsForAsynchronousCoordinatorShutdown()
    {
        var coordinator = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var stopRequested = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var directRecoveryCount = 0;

        var recovery = WorkerStopRecoverySequence.RunAsync(
            coordinator.Task,
            _ => ValueTask.FromException<CoordinatorCommandResult>(
                new IOException("exit command failed")),
            _ =>
            {
                Assert.IsTrue(coordinator.Task.IsCompleted);
                Interlocked.Increment(ref directRecoveryCount);
                return ValueTask.CompletedTask;
            },
            stopRequested.SetResult,
            TestTimeouts);

        await stopRequested.Task;
        Assert.IsFalse(recovery.IsCompleted);
        Assert.AreEqual(0, directRecoveryCount);

        coordinator.SetResult();
        var path = await recovery;

        Assert.AreEqual(
            WorkerStopRecoveryPath.DirectAfterCoordinatorStopped,
            path);
        Assert.AreEqual(1, directRecoveryCount);
    }

    [TestMethod]
    public async Task TimedOutExitCannotCancelIndependentDirectRecoveryToken()
    {
        var coordinator = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);
        CancellationToken exitToken = default;
        CancellationToken directRecoveryToken = default;
        var shortExitTimeout = TestTimeouts with
        {
            CoordinatorExit = TimeSpan.FromMilliseconds(50),
        };

        var path = await WorkerStopRecoverySequence.RunAsync(
            coordinator.Task,
            async token =>
            {
                exitToken = token;
                await Task.Delay(Timeout.InfiniteTimeSpan, token)
                    .ConfigureAwait(false);
                return IdleResult();
            },
            token =>
            {
                directRecoveryToken = token;
                Assert.IsFalse(token.IsCancellationRequested);
                return ValueTask.CompletedTask;
            },
            () => coordinator.TrySetCanceled(),
            shortExitTimeout);

        Assert.AreEqual(
            WorkerStopRecoveryPath.DirectAfterCoordinatorStopped,
            path);
        Assert.IsTrue(exitToken.IsCancellationRequested);
        Assert.IsFalse(directRecoveryToken.IsCancellationRequested);
        Assert.AreNotEqual(exitToken, directRecoveryToken);
    }

    [TestMethod]
    public async Task CoordinatorStopTimeoutDoesNotStartConcurrentDirectRecovery()
    {
        var coordinator = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var directRecoveryCount = 0;
        var shortStopTimeout = TestTimeouts with
        {
            CoordinatorStop = TimeSpan.FromMilliseconds(50),
        };

        var exception = await Assert.ThrowsExactlyAsync<TimeoutException>(() =>
            WorkerStopRecoverySequence.RunAsync(
                coordinator.Task,
                _ => ValueTask.FromException<CoordinatorCommandResult>(
                    new IOException("exit command failed")),
                _ =>
                {
                    Interlocked.Increment(ref directRecoveryCount);
                    return ValueTask.CompletedTask;
                },
                static () => { },
                shortStopTimeout));

        StringAssert.Contains(exception.Message, "direct recovery was not started");
        Assert.AreEqual(0, directRecoveryCount);
        coordinator.TrySetCanceled();
    }

    [TestMethod]
    public async Task NonIdleCoordinatorResultFallsBackAfterCoordinatorStops()
    {
        var coordinator = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var directRecoveryCount = 0;

        var path = await WorkerStopRecoverySequence.RunAsync(
            coordinator.Task,
            _ => ValueTask.FromResult(new CoordinatorCommandResult(
                Accepted: true,
                Generation: 9,
                State: ProtectionState.Recovering,
                Reason: PolicyReasonCode.NoActiveProtectionSession,
                ActiveOutageId: null)),
            _ =>
            {
                Assert.IsTrue(coordinator.Task.IsCompleted);
                Interlocked.Increment(ref directRecoveryCount);
                return ValueTask.CompletedTask;
            },
            () => coordinator.TrySetResult(),
            TestTimeouts);

        Assert.AreEqual(
            WorkerStopRecoveryPath.DirectAfterCoordinatorStopped,
            path);
        Assert.AreEqual(1, directRecoveryCount);
    }

    private static CoordinatorCommandResult IdleResult() => new(
        Accepted: true,
        Generation: 10,
        State: ProtectionState.Idle,
        Reason: PolicyReasonCode.NoActiveProtectionSession,
        ActiveOutageId: null);
}
