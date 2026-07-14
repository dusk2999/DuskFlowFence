using DuskFlowFence.App.Core;
using DuskFlowFence.Domain;

namespace DuskFlowFence.Tests.Unit.App;

[TestClass]
public sealed class OutagePromptCoordinatorTests
{
    [TestMethod]
    public void AutomaticPromptAppearsOncePerOutageAndManualReopenStillWorks()
    {
        var coordinator = new OutagePromptCoordinator();
        var first = AppTestData.ReadyStatus(
            state: ProtectionState.MobileLostBlocked,
            outageId: new OutageId(1),
            promptRequired: true);

        Assert.IsTrue(coordinator.TryBeginAutomaticPrompt(first, out var firstId));
        Assert.AreEqual(new OutageId(1), firstId);
        Assert.IsFalse(coordinator.TryBeginAutomaticPrompt(
            first with { Sequence = 2 },
            out _));

        coordinator.MarkHandled(firstId);
        Assert.IsFalse(coordinator.TryBeginAutomaticPrompt(
            first with { Sequence = 3 },
            out _));
        Assert.IsTrue(coordinator.TryBeginManualPrompt(
            first with { Sequence = 4 },
            out var reopened));
        Assert.AreEqual(firstId, reopened);

        coordinator.Observe(AppTestData.ReadyStatus(sequence: 5));
        var second = first with
        {
            Sequence = 6,
            ActiveOutageId = new OutageId(2),
        };
        Assert.IsTrue(coordinator.TryBeginAutomaticPrompt(second, out var secondId));
        Assert.AreEqual(new OutageId(2), secondId);
        Assert.IsFalse(coordinator.IsCurrent(firstId));
    }

    [TestMethod]
    public void OldOutageCannotBecomeCurrentAgainWithoutNewSignedObservation()
    {
        var coordinator = new OutagePromptCoordinator();
        var outage = new OutageId(12);
        coordinator.Observe(AppTestData.ReadyStatus(
            state: ProtectionState.MobileLostBlocked,
            outageId: outage,
            promptRequired: true));
        coordinator.Observe(AppTestData.ReadyStatus(sequence: 2));

        Assert.IsFalse(coordinator.IsCurrent(outage));
    }
}
