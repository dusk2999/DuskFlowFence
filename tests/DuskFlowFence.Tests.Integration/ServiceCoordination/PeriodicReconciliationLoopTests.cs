using System.Threading.Channels;
using DuskFlowFence.Service.Coordination;

namespace DuskFlowFence.Tests.Integration.ServiceCoordination;

[TestClass]
public sealed class PeriodicReconciliationLoopTests
{
    [TestMethod]
    public async Task TickQueuesObservationAndCancellationStopsLoop()
    {
        var ticks = Channel.CreateUnbounded<bool>();
        var observed = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var observationCount = 0;
        using var cancellation = new CancellationTokenSource();
        var run = PeriodicReconciliationLoop.RunAsync(
            async token => await ticks.Reader.ReadAsync(token).ConfigureAwait(false),
            () =>
            {
                Interlocked.Increment(ref observationCount);
                observed.TrySetResult(true);
            },
            cancellation.Token);

        Assert.IsTrue(ticks.Writer.TryWrite(true));
        _ = await observed.Task.WaitAsync(cancellation.Token);
        Assert.AreEqual(1, Volatile.Read(ref observationCount));

        cancellation.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await run);
    }
}
