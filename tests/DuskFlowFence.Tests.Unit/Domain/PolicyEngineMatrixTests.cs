using DuskFlowFence.Domain;

namespace DuskFlowFence.Tests.Unit.Domain;

[TestClass]
public sealed class PolicyEngineMatrixTests
{
    [TestMethod]
    public void NormalDualEgressUsesCampusForDirectAndMobileForSensitiveTraffic()
    {
        var campus = PolicyTestData.Campus();
        var mobile = PolicyTestData.Mobile();

        var result = PolicyTestData.ReachStable([campus, mobile]);

        Assert.AreEqual(ProtectionState.Protected, result.Snapshot.State);
        Assert.AreEqual(
            TrafficAction.UseCampus,
            result.Snapshot.Traffic.DirectPublicIpv4.Action);
        Assert.AreEqual(
            TrafficAction.UseSelectedMobile,
            result.Snapshot.Traffic.ProxyAndNode.Action);
        Assert.AreEqual(
            TrafficAction.UseMobileDoh,
            result.Snapshot.Traffic.ExternalDns.Action);
        Assert.AreEqual(
            TrafficAction.UseSelectedMobile,
            result.Snapshot.Traffic.Ipv6.Action);
        Assert.AreEqual(
            mobile.Snapshot.Id,
            result.Snapshot.Traffic.ProxyAndNode.InterfaceId);
    }

    [TestMethod]
    public void StableRuntimeOnlyPublishesUntilFingerprintOrReconciliationEpochChanges()
    {
        var interfaces = new[] { PolicyTestData.Campus(), PolicyTestData.Mobile() };
        var stable = PolicyTestData.ReachStable(interfaces);

        Assert.AreEqual(ProtectionState.Protected, stable.Snapshot.State);
        Assert.IsTrue(stable.Snapshot.Actions.Any(static action =>
            action.Kind == PolicyActionKind.RelaxVerifiedPaths));
        Assert.IsFalse(stable.Snapshot.Actions.Any(static action =>
            action.Kind is PolicyActionKind.TerminateDisallowedManagedConnections or
                PolicyActionKind.ConfigureDirectRelay or
                PolicyActionKind.ConfigureDnsBroker or
                PolicyActionKind.ConfigureV2rayN));

        var periodic = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                3,
                PolicyTestData.StartTime.AddSeconds(2),
                interfaces),
            stable.NextContext);
        Assert.HasCount(1, periodic.Snapshot.Actions);
        Assert.AreEqual(
            PolicyActionKind.PublishStatus,
            periodic.Snapshot.Actions[0].Kind);

        var changed = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                4,
                PolicyTestData.StartTime.AddSeconds(3),
                interfaces,
                runtimeFingerprint: "runtime-changed"),
            periodic.NextContext);
        Assert.IsTrue(changed.Snapshot.Actions.Any(static action =>
            action.Kind == PolicyActionKind.TerminateDisallowedManagedConnections));
        Assert.IsTrue(changed.Snapshot.Actions.Any(static action =>
            action.Kind == PolicyActionKind.ConfigureV2rayN));

        var afterChanged = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                5,
                PolicyTestData.StartTime.AddSeconds(4),
                interfaces,
                runtimeFingerprint: "runtime-changed"),
            changed.NextContext);
        Assert.HasCount(1, afterChanged.Snapshot.Actions);
        Assert.AreEqual(
            PolicyActionKind.PublishStatus,
            afterChanged.Snapshot.Actions[0].Kind);

        var forced = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                6,
                PolicyTestData.StartTime.AddSeconds(5),
                interfaces,
                runtimeFingerprint: "runtime-changed",
                runtimeReconfigurationEpoch: 1),
            afterChanged.NextContext);
        Assert.IsTrue(forced.Snapshot.Actions.Any(static action =>
            action.Kind == PolicyActionKind.ConfigureV2rayN));
    }

    [TestMethod]
    public void ExitFromActiveStateRestoresBaselineEvenWhenRecoveryStatusIsStaleCompleted()
    {
        var interfaces = new[] { PolicyTestData.Campus(), PolicyTestData.Mobile() };
        var stable = PolicyTestData.ReachStable(interfaces);

        var recovery = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                3,
                PolicyTestData.StartTime.AddSeconds(2),
                interfaces,
                sessionRequested: false,
                recoveryStatus: RecoveryStatus.Completed),
            stable.NextContext);

        Assert.AreEqual(ProtectionState.Recovering, recovery.Snapshot.State);
        Assert.Contains(
            static action => action.Kind == PolicyActionKind.BeginRecovery,
            recovery.Snapshot.Actions);
        Assert.Contains(
            static action => action.Kind == PolicyActionKind.RestoreBaseline,
            recovery.Snapshot.Actions);

        var idle = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                4,
                PolicyTestData.StartTime.AddSeconds(3),
                interfaces,
                sessionRequested: false,
                recoveryStatus: RecoveryStatus.Completed),
            recovery.NextContext);

        Assert.AreEqual(ProtectionState.Idle, idle.Snapshot.State);
        Assert.Contains(
            static action => action.Kind == PolicyActionKind.RemoveSessionGuards,
            idle.Snapshot.Actions);
    }

    [TestMethod]
    public void CampusPublicFailureMovesPublicDirectToMobileButKeepsCampusInternalTraffic()
    {
        var campus = PolicyTestData.Campus(publicHealth: HealthStatus.Unhealthy);
        var mobile = PolicyTestData.Mobile();

        var result = PolicyTestData.ReachStable([campus, mobile]);

        Assert.AreEqual(ProtectionState.CampusPublicDegraded, result.Snapshot.State);
        Assert.AreEqual(
            TrafficAction.UseCampus,
            result.Snapshot.Traffic.CampusInternalIpv4.Action);
        Assert.AreEqual(
            TrafficAction.UseCampusInternalDns,
            result.Snapshot.Traffic.CampusInternalDns.Action);
        Assert.AreEqual(
            TrafficAction.UseSelectedMobile,
            result.Snapshot.Traffic.DirectPublicIpv4.Action);
        Assert.AreEqual(
            mobile.Snapshot.Id,
            result.Snapshot.Traffic.DirectPublicIpv4.InterfaceId);
    }

    [TestMethod]
    public void MobileLossBlocksSensitiveTrafficBeforeRequestingPrompt()
    {
        var campus = PolicyTestData.Campus();
        var healthyMobile = PolicyTestData.Mobile();
        var stable = PolicyTestData.ReachStable([campus, healthyMobile]);
        var failedMobile = PolicyTestData.Mobile(publicHealth: HealthStatus.Unhealthy);

        var result = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                3,
                PolicyTestData.StartTime.AddSeconds(2),
                [campus, failedMobile]),
            stable.NextContext);

        Assert.AreEqual(ProtectionState.MobileLostBlocked, result.Snapshot.State);
        Assert.AreEqual(ProtectionState.Protected, result.Snapshot.Transition.From);
        Assert.AreEqual(ProtectionState.MobileLostBlocked, result.Snapshot.Transition.To);
        Assert.AreEqual(3, result.Snapshot.Transition.Generation);
        Assert.IsTrue(result.Snapshot.PromptRequired);
        Assert.IsTrue(result.Snapshot.CanOfferCampusOverride);
        Assert.IsNotNull(result.Snapshot.ActiveOutageId);
        Assert.AreEqual(TrafficAction.UseCampus, result.Snapshot.Traffic.DirectPublicIpv4.Action);
        Assert.AreEqual(TrafficAction.Block, result.Snapshot.Traffic.ProxyAndNode.Action);
        Assert.AreEqual(TrafficAction.ReturnServFail, result.Snapshot.Traffic.ExternalDns.Action);
        Assert.AreEqual(TrafficAction.Block, result.Snapshot.Traffic.Ipv6.Action);

        var tighten = result.Snapshot.Actions.Single(
            static action => action.Kind == PolicyActionKind.TightenSensitiveTraffic);
        var prompt = result.Snapshot.Actions.Single(
            static action => action.Kind == PolicyActionKind.ShowMobileOutagePrompt);
        Assert.IsLessThan(prompt.Sequence, tighten.Sequence);
    }

    [TestMethod]
    public void MobileLossWithCampusPublicFailureAlsoBlocksPublicDirectTraffic()
    {
        var campus = PolicyTestData.Campus(publicHealth: HealthStatus.Unhealthy);
        var failedMobile = PolicyTestData.Mobile(publicHealth: HealthStatus.Unhealthy);
        var arming = PolicyTestData.Evaluate(PolicyTestData.Facts(
            1,
            PolicyTestData.StartTime,
            [campus, failedMobile]));

        Assert.AreEqual(ProtectionState.MobileLostBlocked, arming.Snapshot.State);
        Assert.AreEqual(
            TrafficAction.Block,
            arming.Snapshot.Traffic.DirectPublicIpv4.Action);
    }

    [TestMethod]
    public void NodeFaultNeverOffersCampusFallbackAndKeepsDnsAndIpv6OnMobile()
    {
        var campus = PolicyTestData.Campus();
        var mobile = PolicyTestData.Mobile();
        var stable = PolicyTestData.ReachStable([campus, mobile]);

        var result = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                3,
                PolicyTestData.StartTime.AddSeconds(2),
                [campus, mobile],
                nodeHealth: ProxyNodeHealth.Unhealthy),
            stable.NextContext);

        Assert.AreEqual(ProtectionState.NodeFaultBlocked, result.Snapshot.State);
        Assert.IsFalse(result.Snapshot.PromptRequired);
        Assert.IsFalse(result.Snapshot.CanOfferCampusOverride);
        Assert.AreEqual(TrafficAction.Block, result.Snapshot.Traffic.ProxyAndNode.Action);
        Assert.AreEqual(TrafficAction.UseMobileDoh, result.Snapshot.Traffic.ExternalDns.Action);
        Assert.AreEqual(TrafficAction.UseSelectedMobile, result.Snapshot.Traffic.Ipv6.Action);
    }

    [TestMethod]
    public void UnknownNodeHealthUsesArmingFailClosedMatrix()
    {
        var campus = PolicyTestData.Campus();
        var mobile = PolicyTestData.Mobile();
        var stable = PolicyTestData.ReachStable([campus, mobile]);

        var result = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                3,
                PolicyTestData.StartTime.AddSeconds(2),
                [campus, mobile],
                nodeHealth: ProxyNodeHealth.Unknown),
            stable.NextContext);

        Assert.AreEqual(ProtectionState.Arming, result.Snapshot.State);
        Assert.AreEqual(TrafficAction.Block, result.Snapshot.Traffic.ProxyAndNode.Action);
        Assert.AreEqual(TrafficAction.ReturnServFail, result.Snapshot.Traffic.ExternalDns.Action);
        Assert.AreEqual(TrafficAction.Block, result.Snapshot.Traffic.Ipv6.Action);
    }

    [TestMethod]
    public void NoCampusLeavesEveryTrafficClassAtBaseline()
    {
        var result = PolicyTestData.Evaluate(PolicyTestData.Facts(
            1,
            PolicyTestData.StartTime,
            [PolicyTestData.Mobile()]));

        Assert.AreEqual(ProtectionState.Observing, result.Snapshot.State);
        Assert.IsTrue(result.Snapshot.Traffic.All.All(
            static decision => decision.Action == TrafficAction.Baseline));
        Assert.IsNull(result.Snapshot.ActiveOutageId);
    }

    [TestMethod]
    public void UnknownActiveInterfaceCreatesConflictAndNeverAllowsSensitiveTraffic()
    {
        var campus = PolicyTestData.Campus();
        var mobile = PolicyTestData.Mobile();
        var stable = PolicyTestData.ReachStable([campus, mobile]);

        var result = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                3,
                PolicyTestData.StartTime.AddSeconds(2),
                [campus, mobile, PolicyTestData.Unknown()]),
            stable.NextContext);

        Assert.AreEqual(ProtectionState.ConflictBlocked, result.Snapshot.State);
        Assert.AreEqual(PolicyReasonCode.UnknownInterface, result.Snapshot.PrimaryReason);
        Assert.AreEqual(TrafficAction.Block, result.Snapshot.Traffic.ProxyAndNode.Action);
        Assert.AreEqual(TrafficAction.ReturnServFail, result.Snapshot.Traffic.ExternalDns.Action);
        Assert.AreEqual(TrafficAction.Block, result.Snapshot.Traffic.Ipv6.Action);
        Assert.Contains(
            static action => action.Kind == PolicyActionKind.ShowUnknownInterfacePrompt,
            result.Snapshot.Actions);
    }

    [TestMethod]
    public void UnsupportedV2rayNVersionFailsClosedAsConflict()
    {
        var result = PolicyTestData.Evaluate(PolicyTestData.Facts(
            1,
            PolicyTestData.StartTime,
            [PolicyTestData.Campus(), PolicyTestData.Mobile()],
            v2rayNStatus: V2rayNRuntimeStatus.UnsupportedVersion));

        Assert.AreEqual(ProtectionState.ConflictBlocked, result.Snapshot.State);
        Assert.AreEqual(
            PolicyReasonCode.UnsupportedV2rayNVersion,
            result.Snapshot.PrimaryReason);
        Assert.AreEqual(TrafficAction.Block, result.Snapshot.Traffic.ProxyAndNode.Action);
    }

    [TestMethod]
    public void StoppingTunRecoversBeforeReturningToObserving()
    {
        var campus = PolicyTestData.Campus();
        var mobile = PolicyTestData.Mobile();
        var stable = PolicyTestData.ReachStable([campus, mobile]);

        var recovering = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                3,
                PolicyTestData.StartTime.AddSeconds(2),
                [campus, mobile],
                v2rayNStatus: V2rayNRuntimeStatus.TunDisabled),
            stable.NextContext);

        Assert.AreEqual(ProtectionState.Recovering, recovering.Snapshot.State);
        Assert.Contains(
            static action => action.Kind == PolicyActionKind.RestoreBaseline,
            recovering.Snapshot.Actions);

        var observed = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                4,
                PolicyTestData.StartTime.AddSeconds(3),
                [campus, mobile],
                v2rayNStatus: V2rayNRuntimeStatus.TunDisabled,
                recoveryStatus: RecoveryStatus.Completed),
            recovering.NextContext);

        Assert.AreEqual(ProtectionState.Observing, observed.Snapshot.State);
        Assert.IsTrue(observed.Snapshot.Traffic.All.All(
            static decision => decision.Action == TrafficAction.Baseline));
    }

    [TestMethod]
    public void SafeMobileFailoverIsSilentAndRearmsBeforeRelease()
    {
        var campus = PolicyTestData.Campus();
        var preferred = PolicyTestData.Mobile(id: 2, metric: 5);
        var alternate = PolicyTestData.Mobile(
            id: 3,
            mediaType: NetworkMediaType.UsbTethering,
            ssid: null,
            metric: 10);
        var stable = PolicyTestData.ReachStable([campus, preferred, alternate]);
        var failedPreferred = PolicyTestData.Mobile(
            id: 2,
            publicHealth: HealthStatus.Unhealthy,
            metric: 5);

        var failover = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                3,
                PolicyTestData.StartTime.AddSeconds(2),
                [campus, failedPreferred, alternate]),
            stable.NextContext);

        Assert.AreEqual(ProtectionState.Arming, failover.Snapshot.State);
        Assert.IsFalse(failover.Snapshot.PromptRequired);
        Assert.IsNull(failover.Snapshot.ActiveOutageId);
        Assert.AreEqual(
            alternate.Snapshot.Id,
            failover.Snapshot.Network.SelectedMobileInterface?.Id);
        Assert.Contains(
            PolicyReasonCode.MobileInterfaceChanged,
            failover.Snapshot.Reasons);

        var protectedAgain = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                4,
                PolicyTestData.StartTime.AddSeconds(3),
                [campus, failedPreferred, alternate]),
            failover.NextContext);
        Assert.AreEqual(ProtectionState.Protected, protectedAgain.Snapshot.State);
    }

    [TestMethod]
    public void ReusingOrRegressingGenerationIsRejected()
    {
        var facts = PolicyTestData.Facts(
            1,
            PolicyTestData.StartTime,
            [PolicyTestData.Campus(), PolicyTestData.Mobile()]);
        var first = PolicyTestData.Evaluate(facts);

        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
            PolicyTestData.Evaluate(facts, first.NextContext));
    }
}
