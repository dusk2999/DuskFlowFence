using DuskFlowFence.Domain;

namespace DuskFlowFence.Tests.Unit.Domain;

[TestClass]
public sealed class StateTransitionTests
{
    [TestMethod]
    public void InitialProtectionAlwaysPassesThroughArming()
    {
        var result = PolicyTestData.Evaluate(PolicyTestData.Facts(
            1,
            PolicyTestData.StartTime,
            [PolicyTestData.Campus(), PolicyTestData.Mobile()]));

        Assert.AreEqual(ProtectionState.Arming, result.Snapshot.State);
        Assert.AreEqual(TrafficAction.Block, result.Snapshot.Traffic.ProxyAndNode.Action);
        Assert.AreEqual(TrafficAction.ReturnServFail, result.Snapshot.Traffic.ExternalDns.Action);
        Assert.AreEqual(TrafficAction.Block, result.Snapshot.Traffic.Ipv6.Action);
        Assert.Contains(
            static action => action.Kind == PolicyActionKind.VerifyBoundEgress,
            result.Snapshot.Actions);
        Assert.DoesNotContain(
            static action => action.Kind == PolicyActionKind.RelaxVerifiedPaths,
            result.Snapshot.Actions);
    }

    [TestMethod]
    public void ExplicitExitRecoversThenReturnsToIdleAndDropsOutageState()
    {
        var stable = PolicyTestData.ReachStable(
            [PolicyTestData.Campus(), PolicyTestData.Mobile()]);

        var recovering = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                3,
                PolicyTestData.StartTime.AddSeconds(2),
                [PolicyTestData.Campus(), PolicyTestData.Mobile()],
                sessionRequested: false),
            stable.NextContext);

        Assert.AreEqual(ProtectionState.Recovering, recovering.Snapshot.State);
        Assert.AreEqual(TrafficAction.Block, recovering.Snapshot.Traffic.ProxyAndNode.Action);

        var idle = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                4,
                PolicyTestData.StartTime.AddSeconds(3),
                [PolicyTestData.Campus(), PolicyTestData.Mobile()],
                sessionRequested: false,
                recoveryStatus: RecoveryStatus.Completed),
            recovering.NextContext);

        Assert.AreEqual(ProtectionState.Idle, idle.Snapshot.State);
        Assert.IsNull(idle.Snapshot.ActiveOutageId);
        Assert.IsNull(idle.Snapshot.CampusOverride);
        Assert.IsTrue(idle.Snapshot.Traffic.All.All(
            static decision => decision.Action == TrafficAction.Baseline));
        Assert.Contains(
            static action => action.Kind == PolicyActionKind.RemoveSessionGuards,
            idle.Snapshot.Actions);
    }

    [TestMethod]
    public void AygxyCampusAndUsbTetheringProduceProtectedRoleSwapTopology()
    {
        var campusWiFi = PolicyTestData.Campus(
            mediaType: NetworkMediaType.WiFi,
            ssid: "aygxy",
            campusProbeHealth: HealthStatus.Unknown);
        var usbMobile = PolicyTestData.Mobile(
            mediaType: NetworkMediaType.UsbTethering,
            ssid: null);

        var result = PolicyTestData.ReachStable([campusWiFi, usbMobile]);

        Assert.AreEqual(ProtectionState.Protected, result.Snapshot.State);
        Assert.AreEqual(campusWiFi.Snapshot.Id, result.Snapshot.Network.SelectedCampusInterface?.Id);
        Assert.AreEqual(usbMobile.Snapshot.Id, result.Snapshot.Network.SelectedMobileInterface?.Id);
        Assert.AreEqual(usbMobile.Snapshot.Id, result.Snapshot.Traffic.Ipv6.InterfaceId);
    }

    [TestMethod]
    public void ConfigurationChangeAlwaysRearmsWithoutCampusFallback()
    {
        var campus = PolicyTestData.Campus();
        var mobile = PolicyTestData.Mobile();
        var stable = PolicyTestData.ReachStable([campus, mobile]);

        var changing = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                3,
                PolicyTestData.StartTime.AddSeconds(2),
                [campus, mobile],
                v2rayNStatus: V2rayNRuntimeStatus.ConfigurationChanging),
            stable.NextContext);

        Assert.AreEqual(ProtectionState.Arming, changing.Snapshot.State);
        Assert.AreEqual(TrafficAction.Block, changing.Snapshot.Traffic.ProxyAndNode.Action);
        Assert.AreEqual(TrafficAction.ReturnServFail, changing.Snapshot.Traffic.ExternalDns.Action);
        Assert.AreEqual(TrafficAction.Block, changing.Snapshot.Traffic.Ipv6.Action);
    }

    [TestMethod]
    public void ConflictDoesNotRequestUnsafeCoreReconfiguration()
    {
        var result = PolicyTestData.Evaluate(PolicyTestData.Facts(
            1,
            PolicyTestData.StartTime,
            [PolicyTestData.Campus(), PolicyTestData.Mobile()],
            v2rayNStatus: V2rayNRuntimeStatus.UnsupportedTopology));

        Assert.AreEqual(ProtectionState.ConflictBlocked, result.Snapshot.State);
        Assert.DoesNotContain(
            static action => action.Kind == PolicyActionKind.ConfigureV2rayN,
            result.Snapshot.Actions);
        Assert.Contains(
            static action => action.Kind == PolicyActionKind.TightenSensitiveTraffic,
            result.Snapshot.Actions);
    }

    [TestMethod]
    public void FailClosedStableStatesVerifyStructureBeforeRelaxingBlockingRules()
    {
        var campus = PolicyTestData.Campus();
        var mobile = PolicyTestData.Mobile();
        var stable = PolicyTestData.ReachStable([campus, mobile]);
        var mobileLost = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                3,
                PolicyTestData.StartTime.AddSeconds(2),
                [campus, PolicyTestData.Mobile(publicHealth: HealthStatus.Unhealthy)]),
            stable.NextContext);
        var nodeFault = PolicyTestData.Evaluate(
            PolicyTestData.Facts(
                3,
                PolicyTestData.StartTime.AddSeconds(2),
                [campus, mobile],
                nodeHealth: ProxyNodeHealth.Unhealthy),
            stable.NextContext);

        foreach (var snapshot in new[] { mobileLost.Snapshot, nodeFault.Snapshot })
        {
            var actions = snapshot.Actions.Select(static action => action.Kind).ToArray();
            var verifyIndex = Array.IndexOf(actions, PolicyActionKind.VerifyBoundEgress);
            var relaxIndex = Array.IndexOf(actions, PolicyActionKind.RelaxVerifiedPaths);
            Assert.IsGreaterThanOrEqualTo(0, verifyIndex, snapshot.State.ToString());
            Assert.IsGreaterThan(verifyIndex, relaxIndex, snapshot.State.ToString());
            Assert.AreEqual(TrafficAction.Block, snapshot.Traffic.ProxyAndNode.Action);
        }
    }
}
