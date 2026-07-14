using DuskFlowFence.Domain;

namespace DuskFlowFence.Tests.Unit.Domain;

[TestClass]
public sealed class OutageAuthorizationTests
{
    [TestMethod]
    public void AutomaticPromptAppearsOnlyOnceForTheSameOutage()
    {
        var (blocked, campus, failedMobile) = CreateBlockedOutage();

        var repeated = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                4,
                PolicyTestData.StartTime.AddSeconds(3),
                [campus, failedMobile]),
            blocked.NextContext);

        Assert.IsTrue(blocked.Snapshot.PromptRequired);
        Assert.IsFalse(repeated.Snapshot.PromptRequired);
        Assert.AreEqual(blocked.Snapshot.ActiveOutageId, repeated.Snapshot.ActiveOutageId);
        Assert.Contains(
            PolicyReasonCode.PromptAlreadyHandled,
            repeated.Snapshot.Reasons);
    }

    [TestMethod]
    public void ContinueBlockingKeepsSensitiveTrafficBlockedIndefinitely()
    {
        var (blocked, campus, failedMobile) = CreateBlockedOutage();
        var outageId = blocked.Snapshot.ActiveOutageId.GetValueOrDefault();

        var handled = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                4,
                PolicyTestData.StartTime.AddHours(1),
                [campus, failedMobile]),
            blocked.NextContext,
            PolicyCommand.ForOutage(PolicyCommandKind.ContinueBlocking, outageId));
        var stillBlocked = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                5,
                PolicyTestData.StartTime.AddDays(1),
                [campus, failedMobile]),
            handled.NextContext);

        Assert.AreEqual(ProtectionState.MobileLostBlocked, stillBlocked.Snapshot.State);
        Assert.IsFalse(stillBlocked.Snapshot.PromptRequired);
        Assert.AreEqual(TrafficAction.Block, stillBlocked.Snapshot.Traffic.ProxyAndNode.Action);
        Assert.AreEqual(TrafficAction.ReturnServFail, stillBlocked.Snapshot.Traffic.ExternalDns.Action);
        Assert.AreEqual(TrafficAction.Block, stillBlocked.Snapshot.Traffic.Ipv6.Action);
    }

    [TestMethod]
    public void TrayCommandReopensPromptEvenDuringCooldown()
    {
        var (blocked, campus, failedMobile) = CreateBlockedOutage();
        var outageId = blocked.Snapshot.ActiveOutageId.GetValueOrDefault();

        var reopened = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                4,
                PolicyTestData.StartTime.AddSeconds(3),
                [campus, failedMobile]),
            blocked.NextContext,
            PolicyCommand.ForOutage(
                PolicyCommandKind.ReopenBlockedStatePrompt,
                outageId));

        Assert.IsTrue(reopened.Snapshot.PromptRequired);
    }

    [TestMethod]
    public void StaleOutageAuthorizationCannotEnableCampusFallback()
    {
        var (blocked, campus, failedMobile) = CreateBlockedOutage();
        var staleId = new OutageId(
            blocked.Snapshot.ActiveOutageId.GetValueOrDefault().Epoch + 1);

        var result = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                4,
                PolicyTestData.StartTime.AddSeconds(3),
                [campus, failedMobile]),
            blocked.NextContext,
            PolicyCommand.ForOutage(
                PolicyCommandKind.AuthorizeCampusForCurrentOutage,
                staleId));

        Assert.AreEqual(ProtectionState.MobileLostBlocked, result.Snapshot.State);
        Assert.IsNull(result.Snapshot.CampusOverride);
        Assert.AreEqual(TrafficAction.Block, result.Snapshot.Traffic.ProxyAndNode.Action);
        Assert.Contains(PolicyReasonCode.StaleOutageCommand, result.Snapshot.Reasons);
    }

    [TestMethod]
    public void CurrentOutageAuthorizationUsesCampusDohAndEnablesHighRiskState()
    {
        var (blocked, campus, failedMobile) = CreateBlockedOutage();
        var outageId = blocked.Snapshot.ActiveOutageId.GetValueOrDefault();

        var result = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                4,
                PolicyTestData.StartTime.AddSeconds(3),
                [campus, failedMobile]),
            blocked.NextContext,
            PolicyCommand.ForOutage(
                PolicyCommandKind.AuthorizeCampusForCurrentOutage,
                outageId));

        Assert.AreEqual(ProtectionState.CampusOverride, result.Snapshot.State);
        Assert.AreEqual(outageId, result.Snapshot.CampusOverride?.OutageId);
        Assert.IsTrue(result.Snapshot.IsHighRisk);
        Assert.AreEqual(TrafficAction.UseCampus, result.Snapshot.Traffic.ProxyAndNode.Action);
        Assert.AreEqual(TrafficAction.UseCampusDoh, result.Snapshot.Traffic.ExternalDns.Action);
        Assert.AreEqual(TrafficAction.UseCampus, result.Snapshot.Traffic.Ipv6.Action);
        Assert.AreNotEqual(
            TrafficAction.UseCampusInternalDns,
            result.Snapshot.Traffic.ExternalDns.Action);
    }

    [TestMethod]
    public void AnyHealthyMobileRevokesOverrideAndRequiresArming()
    {
        var (blocked, campus, failedMobile) = CreateBlockedOutage();
        var outageId = blocked.Snapshot.ActiveOutageId.GetValueOrDefault();
        var authorized = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                4,
                PolicyTestData.StartTime.AddSeconds(3),
                [campus, failedMobile]),
            blocked.NextContext,
            PolicyCommand.ForOutage(
                PolicyCommandKind.AuthorizeCampusForCurrentOutage,
                outageId));

        var recovered = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                5,
                PolicyTestData.StartTime.AddSeconds(4),
                [campus, PolicyTestData.Mobile()]),
            authorized.NextContext);

        Assert.AreEqual(ProtectionState.Arming, recovered.Snapshot.State);
        Assert.IsNull(recovered.Snapshot.CampusOverride);
        Assert.IsNull(recovered.Snapshot.ActiveOutageId);
        Assert.IsFalse(recovered.Snapshot.PromptRequired);
        Assert.Contains(PolicyReasonCode.MobileRecovered, recovered.Snapshot.Reasons);
        Assert.Contains(
            static action => action.Kind == PolicyActionKind.RevokeCampusOverride,
            recovered.Snapshot.Actions);
    }

    [TestMethod]
    public void CampusPublicJitterDoesNotRevokeCurrentOutageAuthorization()
    {
        var (blocked, campus, failedMobile) = CreateBlockedOutage();
        var outageId = blocked.Snapshot.ActiveOutageId.GetValueOrDefault();
        var authorized = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                4,
                PolicyTestData.StartTime.AddSeconds(3),
                [campus, failedMobile]),
            blocked.NextContext,
            PolicyCommand.ForOutage(
                PolicyCommandKind.AuthorizeCampusForCurrentOutage,
                outageId));
        var degradedCampus = PolicyTestData.Campus(publicHealth: HealthStatus.Unhealthy);

        var jittered = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                5,
                PolicyTestData.StartTime.AddSeconds(4),
                [degradedCampus, failedMobile]),
            authorized.NextContext);

        Assert.AreEqual(ProtectionState.CampusOverride, jittered.Snapshot.State);
        Assert.AreEqual(outageId, jittered.Snapshot.ActiveOutageId);
        Assert.AreEqual(outageId, jittered.Snapshot.CampusOverride?.OutageId);
    }

    [TestMethod]
    public void NewOutageDuringCooldownBlocksImmediatelyAndDefersOnlyThePrompt()
    {
        var (firstBlocked, campus, _) = CreateBlockedOutage();
        var recovered = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                4,
                PolicyTestData.StartTime.AddSeconds(3),
                [campus, PolicyTestData.Mobile()]),
            firstBlocked.NextContext);
        var failedAgain = PolicyTestData.Mobile(publicHealth: HealthStatus.Unhealthy);

        var secondBlocked = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                5,
                PolicyTestData.StartTime.AddSeconds(4),
                [campus, failedAgain]),
            recovered.NextContext);

        Assert.AreEqual(ProtectionState.MobileLostBlocked, secondBlocked.Snapshot.State);
        Assert.AreEqual(TrafficAction.Block, secondBlocked.Snapshot.Traffic.ProxyAndNode.Action);
        Assert.IsFalse(secondBlocked.Snapshot.PromptRequired);
        Assert.Contains(
            PolicyReasonCode.PromptSuppressedByCooldown,
            secondBlocked.Snapshot.Reasons);
        Assert.AreNotEqual(
            firstBlocked.Snapshot.ActiveOutageId,
            secondBlocked.Snapshot.ActiveOutageId);

        var promptAfterCooldown = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                6,
                PolicyTestData.StartTime.AddSeconds(11),
                [campus, failedAgain]),
            secondBlocked.NextContext);
        Assert.IsTrue(promptAfterCooldown.Snapshot.PromptRequired);
    }

    [TestMethod]
    public void MaterialRoleChangeCreatesNewPromptOpportunity()
    {
        var (blocked, campus, failedMobile) = CreateBlockedOutage();
        var firstOutage = blocked.Snapshot.ActiveOutageId;
        var handled = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                4,
                PolicyTestData.StartTime.AddSeconds(3),
                [campus, failedMobile]),
            blocked.NextContext,
            PolicyCommand.ForOutage(
                PolicyCommandKind.ContinueBlocking,
                firstOutage.GetValueOrDefault()));
        var secondCampus = PolicyTestData.Campus(id: 8, metric: 30);

        var changed = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                5,
                PolicyTestData.StartTime.AddSeconds(12),
                [campus, secondCampus, failedMobile]),
            handled.NextContext);

        Assert.AreEqual(ProtectionState.MobileLostBlocked, changed.Snapshot.State);
        Assert.AreNotEqual(firstOutage, changed.Snapshot.ActiveOutageId);
        Assert.IsTrue(changed.Snapshot.PromptRequired);
    }

    private static (
        PolicyEvaluationResult Blocked,
        InterfaceFacts Campus,
        InterfaceFacts FailedMobile) CreateBlockedOutage()
    {
        var campus = PolicyTestData.Campus();
        var healthyMobile = PolicyTestData.Mobile();
        var stable = PolicyTestData.ReachStable([campus, healthyMobile]);
        var failedMobile = PolicyTestData.Mobile(publicHealth: HealthStatus.Unhealthy);
        var blocked = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                3,
                PolicyTestData.StartTime.AddSeconds(2),
                [campus, failedMobile]),
            stable.NextContext);
        return (blocked, campus, failedMobile);
    }
}
