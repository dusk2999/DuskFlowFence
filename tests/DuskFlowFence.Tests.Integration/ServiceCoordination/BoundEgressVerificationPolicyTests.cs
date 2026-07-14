using DuskFlowFence.Domain;
using DuskFlowFence.Service.Coordination;
using DuskFlowFence.Service.Runtime;

namespace DuskFlowFence.Tests.Integration.ServiceCoordination;

[TestClass]
public sealed class BoundEgressVerificationPolicyTests
{
    [TestMethod]
    public void MobileBoundStatesRequireSelectedMobileProof()
    {
        foreach (var state in new[]
                 {
                     ProtectionState.Arming,
                     ProtectionState.Protected,
                     ProtectionState.CampusPublicDegraded,
                 })
        {
            Assert.AreEqual(
                BoundEgressVerificationTarget.SelectedMobile,
                BoundEgressVerificationPolicy.GetTarget(state),
                state.ToString());
        }
    }

    [TestMethod]
    public void CampusOverrideRequiresSelectedCampusProof()
    {
        Assert.AreEqual(
            BoundEgressVerificationTarget.SelectedCampus,
            BoundEgressVerificationPolicy.GetTarget(ProtectionState.CampusOverride));
    }

    [TestMethod]
    public void FailClosedStableStatesRequireOnlyStructuralProof()
    {
        foreach (var state in new[]
                 {
                     ProtectionState.MobileLostBlocked,
                     ProtectionState.NodeFaultBlocked,
                 })
        {
            Assert.AreEqual(
                BoundEgressVerificationTarget.StructuralOnly,
                BoundEgressVerificationPolicy.GetTarget(state),
                state.ToString());
        }
    }

    [TestMethod]
    public void StateWithoutVerifyActionCannotAcquireAValidationTarget()
    {
        var exception = Assert.ThrowsExactly<ProtectionCoordinatorException>(() =>
            BoundEgressVerificationPolicy.GetTarget(ProtectionState.ConflictBlocked));

        Assert.AreEqual("runtime.verification-state-unsupported", exception.ReasonCode);
    }
}
