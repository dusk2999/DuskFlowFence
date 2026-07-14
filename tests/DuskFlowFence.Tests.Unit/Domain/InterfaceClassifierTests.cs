using DuskFlowFence.Domain;

namespace DuskFlowFence.Tests.Unit.Domain;

[TestClass]
public sealed class InterfaceClassifierTests
{
    [TestMethod]
    public void CampusEvidenceOverridesMobileHeuristicsAndRememberedMobile()
    {
        var facts = PolicyTestData.Interface(
            id: 1,
            mediaType: NetworkMediaType.WiFi,
            ssid: "phone-looking-network",
            rememberedRole: RememberedInterfaceRole.Mobile,
            campusProbeHealth: HealthStatus.Healthy,
            publicHealth: HealthStatus.Healthy,
            metric: 10,
            hasDefaultRoute: true);

        var result = InterfaceClassifier.Classify(
            facts,
            InterfaceClassifierOptions.Default);

        Assert.AreEqual(InterfaceRole.Campus, result.Role);
        Assert.AreEqual(
            InterfaceClassificationReason.DirectedCampusProbeSucceeded,
            result.Reason);
        Assert.IsTrue(result.CampusEvidence.HasFlag(CampusEvidence.DirectedCampusProbe));
        Assert.IsTrue(result.MobileEvidence.HasFlag(MobileEvidence.RememberedMobile));
        Assert.IsFalse(result.IsSafeMobile);
    }

    [TestMethod]
    public void DefaultCampusSsidClassifiesAsCampusWithoutSuccessfulProbe()
    {
        var facts = PolicyTestData.Campus(
            mediaType: NetworkMediaType.WiFi,
            ssid: "AYGXY",
            campusProbeHealth: HealthStatus.Unknown);

        var result = InterfaceClassifier.Classify(
            facts,
            InterfaceClassifierOptions.Default);

        Assert.AreEqual(InterfaceRole.Campus, result.Role);
        Assert.AreEqual(InterfaceClassificationReason.CampusSsidMatched, result.Reason);
    }

    [TestMethod]
    public void MobileCandidateNeedsLinkDefaultRouteAndPublicHealthToBeSafe()
    {
        var noInternet = PolicyTestData.Mobile(publicHealth: HealthStatus.Unhealthy);
        var noDefaultRoute = PolicyTestData.Mobile(id: 3, hasDefaultRoute: false);
        var healthy = PolicyTestData.Mobile(id: 4);

        var classification = InterfaceClassifier.Classify(
            new NetworkFactsSnapshot([noInternet, noDefaultRoute, healthy]),
            InterfaceClassifierOptions.Default);

        Assert.HasCount(3, classification.Interfaces);
        Assert.HasCount(1, classification.SafeMobileInterfaces);
        Assert.AreEqual(healthy.Snapshot.Id, classification.SelectedMobileInterface?.Id);
    }

    [TestMethod]
    public void UnknownActiveEgressIsNeverSelectedAsMobile()
    {
        var unknown = PolicyTestData.Unknown();

        var classification = InterfaceClassifier.Classify(
            new NetworkFactsSnapshot([unknown]),
            InterfaceClassifierOptions.Default);

        Assert.IsTrue(classification.HasUnknownEgress);
        Assert.IsFalse(classification.HasSafeMobile);
        Assert.AreEqual(InterfaceRole.Unknown, classification.Interfaces[0].Role);
    }

    [TestMethod]
    public void DownUnknownInterfaceDoesNotCreateAnActiveConflict()
    {
        var unknown = PolicyTestData.Unknown(linkActive: false);

        var classification = InterfaceClassifier.Classify(
            new NetworkFactsSnapshot([unknown]),
            InterfaceClassifierOptions.Default);

        Assert.IsFalse(classification.HasUnknownEgress);
    }

    [TestMethod]
    public void SelectsLowestWindowsRouteMetricAmongOnlySafeMobileCandidates()
    {
        var slower = PolicyTestData.Mobile(id: 2, metric: 40);
        var faster = PolicyTestData.Mobile(
            id: 3,
            mediaType: NetworkMediaType.UsbTethering,
            ssid: null,
            metric: 5);

        var classification = InterfaceClassifier.Classify(
            new NetworkFactsSnapshot([slower, faster]),
            InterfaceClassifierOptions.Default);

        Assert.HasCount(2, classification.SafeMobileInterfaces);
        Assert.AreEqual(faster.Snapshot.Id, classification.SelectedMobileInterface?.Id);
    }

    [TestMethod]
    public void ExpectedV2rayNTunIsIgnoredButAnotherTunIsAConflict()
    {
        var expected = PolicyTestData.Tun(10, expected: true);
        var other = PolicyTestData.Tun(11, expected: false);

        var classification = InterfaceClassifier.Classify(
            new NetworkFactsSnapshot([expected, other]),
            InterfaceClassifierOptions.Default);

        Assert.HasCount(1, classification.ConflictingTunOrVpnInterfaces);
        Assert.AreEqual(other.Snapshot.Id, classification.ConflictingTunOrVpnInterfaces[0].Id);
        Assert.AreEqual(InterfaceRole.Ineligible, classification.Interfaces[0].Role);
        Assert.AreEqual(InterfaceRole.Ineligible, classification.Interfaces[1].Role);
    }

    [TestMethod]
    public void ManagedTunRestartDoesNotChangePhysicalRoleSignature()
    {
        var campus = PolicyTestData.Campus();
        var mobile = PolicyTestData.Mobile();
        var expectedTun = PolicyTestData.Tun(10, expected: true);

        var withoutTun = InterfaceClassifier.Classify(
            new NetworkFactsSnapshot([campus, mobile]),
            InterfaceClassifierOptions.Default);
        var withTun = InterfaceClassifier.Classify(
            new NetworkFactsSnapshot([campus, mobile, expectedTun]),
            InterfaceClassifierOptions.Default);

        Assert.AreEqual(withoutTun.RoleSignature, withTun.RoleSignature);
    }
}
