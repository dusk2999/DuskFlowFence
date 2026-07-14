using DuskFlowFence.Service.Coordination;
using DuskFlowFence.Service.Runtime;

namespace DuskFlowFence.Tests.Integration.ServiceCoordination;

[TestClass]
public sealed class EmergencyCoreStopSequenceTests
{
    [TestMethod]
    public async Task ApprovalAndFirstPathFailuresDoNotSkipRemainingExactPaths()
    {
        var first = Path.GetFullPath(@"C:\DuskFlowFenceTest\xray.exe");
        var second = Path.GetFullPath(@"C:\DuskFlowFenceTest\xray-original.exe");
        var attempts = new List<string>();
        var approvalFailure = new InvalidOperationException("approval-loop-fault");
        var firstPathFailure = new UnauthorizedAccessException("kill-denied");

        var observed = await Assert.ThrowsExactlyAsync<AggregateException>(async () =>
            await EmergencyCoreStopSequence.RunAsync(
                () => Task.FromException(approvalFailure),
                [first, second],
                (path, _) =>
                {
                    attempts.Add(path);
                    return string.Equals(path, first, StringComparison.OrdinalIgnoreCase)
                        ? ValueTask.FromException(firstPathFailure)
                        : ValueTask.CompletedTask;
                },
                CancellationToken.None));

        CollectionAssert.AreEqual(new[] { first, second }, attempts);
        CollectionAssert.AreEquivalent(
            new Exception[] { approvalFailure, firstPathFailure },
            observed.InnerExceptions.ToArray());
    }

    [TestMethod]
    public async Task CoreStopFailureStillAttemptsHelpersAndReportsIncompleteStop()
    {
        var helpersAttempted = false;

        var observed = await Assert.ThrowsExactlyAsync<ProtectionCoordinatorException>(
            async () => await WindowsProtectionActionExecutor
                .StopManagedTrafficComponentsAsync(
                    _ => ValueTask.FromException(
                        new UnauthorizedAccessException("core-kill-denied")),
                    _ =>
                    {
                        helpersAttempted = true;
                        return ValueTask.CompletedTask;
                    },
                    CancellationToken.None));

        Assert.IsTrue(helpersAttempted);
        Assert.AreEqual("runtime.emergency-managed-stop-incomplete", observed.ReasonCode);
    }
}
