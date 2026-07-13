using DuskFlowFence.Domain;

namespace DuskFlowFence.Tests.Unit;

[TestClass]
public sealed class ProductBaselineTests
{
    [TestMethod]
    public void ProductIdentityMatchesConfirmedNameAndSlogan()
    {
        Assert.AreEqual("DuskFlowFence", ProductInfo.Name);
        Assert.AreEqual("让每一种流量走正确的出口", ProductInfo.Slogan);
        Assert.IsFalse(
            ProductInfo.Name.Contains(
                "RoutePilot",
                StringComparison.OrdinalIgnoreCase));
    }

    [TestMethod]
    public void ProtectionStateContainsFailClosedAndRecoveryStates()
    {
        CollectionAssert.IsSubsetOf(
            new[]
            {
                ProtectionState.Arming,
                ProtectionState.MobileLostBlocked,
                ProtectionState.ConflictBlocked,
                ProtectionState.Recovering,
            },
            Enum.GetValues<ProtectionState>());
    }
}
