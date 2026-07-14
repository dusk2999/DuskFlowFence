using DuskFlowFence.Domain;

namespace DuskFlowFence.Tests.Unit.Domain;

[TestClass]
public sealed class PolicyInvariantValidatorTests
{
    [TestMethod]
    public void EngineGeneratedProtectedPolicySatisfiesEveryDomainInvariant()
    {
        var result = PolicyTestData.ReachStable(
            [PolicyTestData.Campus(), PolicyTestData.Mobile()]);

        var violations = PolicyInvariantValidator.Validate(result.Snapshot);

        Assert.HasCount(0, violations);
    }

    [TestMethod]
    public void ValidatorRejectsProxyCampusUseOutsideOverride()
    {
        var result = PolicyTestData.ReachStable(
            [PolicyTestData.Campus(), PolicyTestData.Mobile()]);
        var invalidTraffic = result.Snapshot.Traffic with
        {
            ProxyAndNode = result.Snapshot.Traffic.ProxyAndNode with
            {
                Action = TrafficAction.UseCampus,
                InterfaceId = result.Snapshot.Network.SelectedCampusInterface?.Id,
            },
        };
        var invalidSnapshot = result.Snapshot with { Traffic = invalidTraffic };

        var violations = PolicyInvariantValidator.Validate(invalidSnapshot);

        Assert.Contains(
            static violation =>
                violation.Invariant ==
                SafetyInvariantId.Inv01CoreCannotUseCampusWithoutOverride,
            violations);
        Assert.ThrowsExactly<InvalidOperationException>(() =>
            PolicyInvariantValidator.EnsureValid(invalidSnapshot));
    }

    [TestMethod]
    public void SameRequestProducesTheSameStateMatrixActionsAndContext()
    {
        var requestFacts = PolicyTestData.Facts(
            1,
            PolicyTestData.StartTime,
            [PolicyTestData.Campus(), PolicyTestData.Mobile()]);

        var first = PolicyTestData.Evaluate(requestFacts);
        var second = PolicyTestData.Evaluate(requestFacts);

        Assert.AreEqual(first.Snapshot.State, second.Snapshot.State);
        CollectionAssert.AreEqual(
            first.Snapshot.Traffic.All.ToArray(),
            second.Snapshot.Traffic.All.ToArray());
        CollectionAssert.AreEqual(
            first.Snapshot.Actions.ToArray(),
            second.Snapshot.Actions.ToArray());
        Assert.AreEqual(first.NextContext, second.NextContext);
    }

    [TestMethod]
    public void PromptCooldownOutsideConfirmedRangeIsRejected()
    {
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
            new PolicySettings(
                InterfaceClassifierOptions.Default,
                TimeSpan.FromSeconds(4)));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
            new PolicySettings(
                InterfaceClassifierOptions.Default,
                TimeSpan.FromSeconds(11)));

        var minimum = new PolicySettings(
            InterfaceClassifierOptions.Default,
            TimeSpan.FromSeconds(5));
        var maximum = new PolicySettings(
            InterfaceClassifierOptions.Default,
            TimeSpan.FromSeconds(10));
        Assert.AreEqual(TimeSpan.FromSeconds(5), minimum.PromptCooldown);
        Assert.AreEqual(TimeSpan.FromSeconds(10), maximum.PromptCooldown);
    }

    [TestMethod]
    public void EveryReasonHasAUniqueStableCodeAndChineseUserMessage()
    {
        var descriptors = Enum
            .GetValues<PolicyReasonCode>()
            .Select(PolicyReasonCatalog.Get)
            .ToArray();

        Assert.AreEqual(
            descriptors.Length,
            descriptors.Select(static item => item.StableCode).Distinct().Count());
        Assert.IsTrue(descriptors.All(static item =>
            !string.IsNullOrWhiteSpace(item.UserMessage)));
    }
}
