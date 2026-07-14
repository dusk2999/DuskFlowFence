using DuskFlowFence.Network.Abstractions.Wfp;

namespace DuskFlowFence.Tests.Unit.Wfp;

[TestClass]
public sealed class WfpPolicyCompilerTests
{
    private static readonly WfpApplicationPath CoreXray =
        new(@"C:\DuskFlowFenceTest\xray.exe");

    private static readonly WfpApplicationPath CoreSingBox =
        new(@"C:\DuskFlowFenceTest\sing-box.exe");

    private static readonly WfpApplicationPath Relay =
        new(@"C:\DuskFlowFenceTest\DuskFlowFence.DirectRelay.exe");

    private static readonly WfpApplicationPath Broker =
        new(@"C:\DuskFlowFenceTest\DuskFlowFence.DnsBroker.exe");

    private static readonly WfpApplicationPath Service =
        new(@"C:\DuskFlowFenceTest\DuskFlowFence.Service.exe");

    private static readonly WfpInterfaceLuid CampusOne = new(0x1001);
    private static readonly WfpInterfaceLuid CampusTwo = new(0x1002);
    private static readonly WfpInterfaceLuid MobileOne = new(0x2001);

    [TestMethod]
    public void CoreGuardBlocksGloballyAndOnlyPermitsExactVerifiedMobileSources()
    {
        var plan = new CoreCampusGuardPlan(
            [CoreXray, CoreSingBox],
            [CampusOne, CampusTwo],
            WfpCampusAuthorization.Denied,
            [
                new WfpLocalEgressBinding(
                    MobileOne,
                    WfpIpPrefix.Parse("192.168.43.20/32")),
                new WfpLocalEgressBinding(
                    MobileOne,
                    WfpIpPrefix.Parse("2001:db8:43::20/128")),
            ]);

        var result = WfpPolicyCompiler.CompileGuardSet(7, [plan]);

        Assert.HasCount(8, result.Rules);
        Assert.HasCount(4, result.Rules.Where(static rule =>
            rule.Action == WfpFilterAction.Block &&
            rule.Weight == WfpRuleWeights.ApplicationInterfaceBlock &&
            !rule.Conditions.OfType<WfpInterfaceCondition>().Any() &&
            !rule.Conditions.OfType<WfpNextHopInterfaceCondition>().Any() &&
            !rule.Conditions.OfType<WfpLocalAddressCondition>().Any()));
        Assert.HasCount(4, result.Rules.Where(static rule =>
            rule.Action == WfpFilterAction.Permit &&
            rule.Weight == WfpRuleWeights.VerifiedCoreEgressPermit));

        foreach (var application in plan.ProtectedCoreApplications)
        {
            foreach (var binding in plan.PermittedEgressBindings)
            {
                Assert.HasCount(
                    1,
                    result.Rules.Where(rule =>
                        rule.AddressFamily == binding.LocalAddress.AddressFamily &&
                        rule.Action == WfpFilterAction.Permit &&
                        rule.Conditions.Contains(new WfpApplicationCondition(application)) &&
                        rule.Conditions.Contains(new WfpInterfaceCondition(MobileOne)) &&
                        rule.Conditions.Contains(new WfpNextHopInterfaceCondition(MobileOne)) &&
                        rule.Conditions.Contains(new WfpLocalAddressCondition(
                            binding.LocalAddress))));
            }
        }
    }

    [TestMethod]
    public void CoreGuardOnlyPermitsExactCampusSourceForExplicitCurrentOutageAuthorization()
    {
        var plan = new CoreCampusGuardPlan(
            [CoreXray],
            [CampusOne],
            WfpCampusAuthorization.CurrentOutageAuthorized,
            [new WfpLocalEgressBinding(
                CampusOne,
                WfpIpPrefix.Parse("172.16.206.20/32"))]);

        var result = WfpPolicyCompiler.CompileGuardSet(1, [plan]);

        Assert.HasCount(3, result.Rules);
        Assert.HasCount(
            2,
            result.Rules.Where(static rule =>
                rule.Action == WfpFilterAction.Block &&
                !rule.Conditions.OfType<WfpInterfaceCondition>().Any() &&
                !rule.Conditions.OfType<WfpNextHopInterfaceCondition>().Any()));
        Assert.HasCount(
            1,
            result.Rules.Where(static rule =>
                rule.Action == WfpFilterAction.Permit &&
                rule.Weight == WfpRuleWeights.VerifiedCoreEgressPermit &&
                rule.Conditions.Contains(new WfpInterfaceCondition(CampusOne)) &&
                rule.Conditions.Contains(new WfpNextHopInterfaceCondition(CampusOne)) &&
                rule.Conditions.Contains(new WfpLocalAddressCondition(
                    WfpIpPrefix.Parse("172.16.206.20/32")))));
    }

    [TestMethod]
    public void CampusAndEgressScopedGuardsUseActualNextHopInterface()
    {
        var result = WfpPolicyCompiler.Compile(1, CreateCompletePlan());

        Assert.IsFalse(result.Rules.Any(static rule =>
            rule.Conditions.OfType<WfpInterfaceCondition>().Any()));
        CollectionAssert.AreEquivalent(
            new[]
            {
                WfpGuardGroup.RelayGuard,
                WfpGuardGroup.DnsBrokerGuard,
                WfpGuardGroup.GlobalCampusIpv6Guard,
                WfpGuardGroup.GlobalCampusDnsGuard,
                WfpGuardGroup.ServiceProbeGuard,
            },
            result.Rules
                .Where(static rule =>
                    rule.Conditions.OfType<WfpNextHopInterfaceCondition>().Any())
                .Select(static rule => rule.Group)
                .Distinct()
                .ToArray());
    }

    [TestMethod]
    [DataRow(WfpPolicyMode.Protected, 8, 0)]
    [DataRow(WfpPolicyMode.MobileLostBlocked, 8, 0)]
    [DataRow(WfpPolicyMode.CampusPublicDegraded, 10, 1)]
    [DataRow(WfpPolicyMode.Arming, 9, 0)]
    [DataRow(WfpPolicyMode.NodeFaultBlocked, 9, 0)]
    [DataRow(WfpPolicyMode.ConflictBlocked, 9, 0)]
    public void RelayGuardCompilesFailClosedModeMatrix(
        WfpPolicyMode mode,
        int expectedRuleCount,
        int expectedCampusPrefixPermits)
    {
        var plan = CreateRelayPlan(mode, WfpCampusAuthorization.Denied);

        var result = WfpPolicyCompiler.CompileGuardSet(2, [plan]);

        Assert.HasCount(expectedRuleCount, result.Rules);
        Assert.HasCount(
            expectedCampusPrefixPermits,
            result.Rules.Where(static rule =>
                rule.Action == WfpFilterAction.Permit &&
                rule.Weight == WfpRuleWeights.CampusInternalPrefixPermit));
        Assert.HasCount(
            1,
            result.Rules.Where(static rule =>
                rule.AddressFamily == WfpAddressFamily.IPv6 &&
                rule.Conditions.Count == 2 &&
                rule.Action == WfpFilterAction.Block));
    }

    [TestMethod]
    public void RelayGuardCampusOverrideRequiresMatchingAuthorization()
    {
        var unauthorized = CreateRelayPlan(
            WfpPolicyMode.CampusOverride,
            WfpCampusAuthorization.Denied);
        var authorized = CreateRelayPlan(
            WfpPolicyMode.CampusOverride,
            WfpCampusAuthorization.CurrentOutageAuthorized);

        Assert.ThrowsExactly<WfpPolicyCompilationException>(() =>
            WfpPolicyCompiler.CompileGuardSet(3, [unauthorized]));
        Assert.IsEmpty(WfpPolicyCompiler.CompileGuardSet(3, [authorized]).Rules);
    }

    [TestMethod]
    public void RelayGuardRejectsIpv6CampusPrefixAndNonDohEndpoint()
    {
        var ipv6PrefixPlan = new RelayGuardPlan(
            Relay,
            [CampusOne],
            WfpCampusAuthorization.Denied,
            WfpPolicyMode.CampusPublicDegraded,
            [WfpIpPrefix.Parse("2001:db8::/32")],
            [Doh("1.1.1.1/32")]);
        var invalidDohPlan = new RelayGuardPlan(
            Relay,
            [CampusOne],
            WfpCampusAuthorization.Denied,
            WfpPolicyMode.Protected,
            [],
            [new WfpEndpointConstraint(
                WfpIpPrefix.Parse("1.1.1.1/32"),
                WfpIpProtocol.Tcp,
                8443)]);

        Assert.ThrowsExactly<WfpPolicyCompilationException>(() =>
            WfpPolicyCompiler.CompileGuardSet(1, [ipv6PrefixPlan]));
        Assert.ThrowsExactly<WfpPolicyCompilationException>(() =>
            WfpPolicyCompiler.CompileGuardSet(1, [invalidDohPlan]));
    }

    [TestMethod]
    public void RelaySensitiveBlocksOutrankCampusPrefixPermit()
    {
        var plan = CreateRelayPlan(
            WfpPolicyMode.CampusPublicDegraded,
            WfpCampusAuthorization.Denied);

        var result = WfpPolicyCompiler.CompileGuardSet(3, [plan]);
        var prefixPermit = result.Rules.Single(static rule =>
            rule.Action == WfpFilterAction.Permit &&
            rule.Weight == WfpRuleWeights.CampusInternalPrefixPermit);
        var relayDnsAndDohBlocks = result.Rules.Where(static rule =>
            rule.Action == WfpFilterAction.Block &&
            rule.Conditions.Any(static condition => condition is WfpRemotePortCondition))
            .ToArray();

        Assert.IsNotEmpty(relayDnsAndDohBlocks);
        Assert.IsTrue(relayDnsAndDohBlocks.All(rule =>
            rule.Weight == WfpRuleWeights.ApplicationSensitiveBlock &&
            rule.Weight > prefixPermit.Weight));
    }

    [TestMethod]
    public void DnsBrokerGuardBlocksBothFamiliesPerCampusInterface()
    {
        var plan = new DnsBrokerGuardPlan(
            Broker,
            [CampusOne, CampusTwo],
            WfpCampusAuthorization.Denied,
            CampusDnsEndpoints());

        var result = WfpPolicyCompiler.CompileGuardSet(4, [plan]);

        Assert.HasCount(4, result.Rules);
        CollectionAssert.AreEquivalent(
            new[] { WfpAddressFamily.IPv4, WfpAddressFamily.IPv6 },
            result.Rules.Select(static rule => rule.AddressFamily).Distinct().ToArray());
        Assert.IsTrue(result.Rules.All(static rule =>
            rule.Weight == WfpRuleWeights.ApplicationInterfaceBlock &&
            rule.Conditions.OfType<WfpApplicationCondition>().Single().Application.Equals(Broker)));
    }

    [TestMethod]
    public void GlobalIpv6GuardBlocksEveryCampusInterfaceAndOnlyPermitsVerifiedControl()
    {
        var control = new WfpEndpointConstraint(
            WfpIpPrefix.Parse("ff02::/16"),
            WfpIpProtocol.IcmpV6,
            remotePort: null);
        var plan = new GlobalCampusIpv6GuardPlan(
            [CampusOne, CampusTwo],
            WfpCampusAuthorization.Denied,
            [control]);

        var result = WfpPolicyCompiler.CompileGuardSet(5, [plan]);

        Assert.HasCount(4, result.Rules);
        Assert.HasCount(
            2,
            result.Rules.Where(static rule =>
                rule.Action == WfpFilterAction.Block &&
                rule.Weight == WfpRuleWeights.GlobalSensitiveBlock));
        Assert.HasCount(
            2,
            result.Rules.Where(static rule =>
                rule.Action == WfpFilterAction.Permit &&
                rule.Weight == WfpRuleWeights.LinkLocalAndControlPermit));
        Assert.IsTrue(result.Rules.All(static rule =>
            rule.AddressFamily == WfpAddressFamily.IPv6));
    }

    [TestMethod]
    public void GlobalIpv6GuardRejectsBroadOrNonIcmpControlExceptions()
    {
        var plan = new GlobalCampusIpv6GuardPlan(
            [CampusOne],
            WfpCampusAuthorization.Denied,
            [new WfpEndpointConstraint(
                WfpIpPrefix.Parse("2001:db8::/32"),
                WfpIpProtocol.Tcp,
                443)]);

        Assert.ThrowsExactly<WfpPolicyCompilationException>(() =>
            WfpPolicyCompiler.CompileGuardSet(1, [plan]));
    }

    [TestMethod]
    public void GlobalDnsGuardExpandsPortsFamiliesDohAndExactBrokerPermits()
    {
        var plan = new GlobalCampusDnsGuardPlan(
            Broker,
            [CampusOne],
            WfpCampusAuthorization.Denied,
            CampusDnsEndpoints(),
            [
                Doh("1.1.1.1/32"),
                new WfpEndpointConstraint(
                    WfpIpPrefix.Parse("1.0.0.1/32"),
                    WfpIpProtocol.Udp,
                    443),
                Doh("2606:4700:4700::1111/128"),
            ]);

        var result = WfpPolicyCompiler.CompileGuardSet(6, [plan]);

        Assert.HasCount(11, result.Rules);
        Assert.HasCount(
            6,
            result.Rules.Where(static rule =>
                rule.Action == WfpFilterAction.Block &&
                rule.Conditions.Any(static condition => condition is WfpRemotePortCondition port &&
                    port.Port is 53 or 853) &&
                !rule.Conditions.OfType<WfpRemoteAddressCondition>().Any()));
        Assert.HasCount(
            3,
            result.Rules.Where(static rule =>
                rule.Action == WfpFilterAction.Block &&
                rule.Conditions.OfType<WfpRemotePortCondition>().Single().Port == 443));
        Assert.HasCount(
            2,
            result.Rules.Where(static rule =>
                rule.Action == WfpFilterAction.Permit &&
                rule.Weight == WfpRuleWeights.CampusDnsPermit &&
                rule.Conditions.OfType<WfpApplicationCondition>().Single().Application.Equals(Broker)));
    }

    [TestMethod]
    public void GlobalDnsGuardRejectsNonExactOrIpv6CampusDnsPermit()
    {
        var nonExact = new GlobalCampusDnsGuardPlan(
            Broker,
            [CampusOne],
            WfpCampusAuthorization.Denied,
            [new WfpEndpointConstraint(
                WfpIpPrefix.Parse("172.16.0.0/16"),
                WfpIpProtocol.Udp,
                53)],
            []);
        var ipv6 = new GlobalCampusDnsGuardPlan(
            Broker,
            [CampusOne],
            WfpCampusAuthorization.Denied,
            [new WfpEndpointConstraint(
                WfpIpPrefix.Parse("2001:db8::53/128"),
                WfpIpProtocol.Udp,
                53)],
            []);

        Assert.ThrowsExactly<WfpPolicyCompilationException>(() =>
            WfpPolicyCompiler.CompileGuardSet(1, [nonExact]));
        Assert.ThrowsExactly<WfpPolicyCompilationException>(() =>
            WfpPolicyCompiler.CompileGuardSet(1, [ipv6]));
    }

    [TestMethod]
    public void ExplicitOutageAuthorizationKeepsDnsIsolationAndOnlyPermitsBrokerDoh()
    {
        WfpGuardPlan[] authorizedGuards =
        [
            new CoreCampusGuardPlan(
                [CoreXray],
                [CampusOne],
                WfpCampusAuthorization.CurrentOutageAuthorized,
                [new WfpLocalEgressBinding(
                    CampusOne,
                    WfpIpPrefix.Parse("172.16.206.20/32"))]),
            CreateRelayPlan(
                WfpPolicyMode.CampusOverride,
                WfpCampusAuthorization.CurrentOutageAuthorized),
            new DnsBrokerGuardPlan(
                Broker,
                [CampusOne],
                WfpCampusAuthorization.CurrentOutageAuthorized,
                CampusDnsEndpoints()),
            new GlobalCampusIpv6GuardPlan(
                [CampusOne],
                WfpCampusAuthorization.CurrentOutageAuthorized,
                []),
            new GlobalCampusDnsGuardPlan(
                Broker,
                [CampusOne],
                WfpCampusAuthorization.CurrentOutageAuthorized,
                CampusDnsEndpoints(),
                [Doh("1.1.1.1/32")]),
        ];

        var result = WfpPolicyCompiler.CompileGuardSet(7, authorizedGuards);

        Assert.IsNotEmpty(result.Rules);
        Assert.IsTrue(result.Rules.All(static rule =>
            rule.Group is WfpGuardGroup.CoreCampusGuard or
                WfpGuardGroup.GlobalCampusDnsGuard));
        Assert.HasCount(
            2,
            result.Rules.Where(static rule =>
                rule.Group == WfpGuardGroup.CoreCampusGuard &&
                rule.Action == WfpFilterAction.Block &&
                !rule.Conditions.OfType<WfpInterfaceCondition>().Any() &&
                !rule.Conditions.OfType<WfpNextHopInterfaceCondition>().Any()));
        Assert.HasCount(
            1,
            result.Rules.Where(static rule =>
                rule.Group == WfpGuardGroup.CoreCampusGuard &&
                rule.Action == WfpFilterAction.Permit &&
                rule.Weight == WfpRuleWeights.VerifiedCoreEgressPermit &&
                rule.Conditions.Contains(new WfpInterfaceCondition(CampusOne)) &&
                rule.Conditions.Contains(new WfpNextHopInterfaceCondition(CampusOne))));
        Assert.IsTrue(result.Rules
            .Where(static rule =>
                rule.Group == WfpGuardGroup.GlobalCampusDnsGuard &&
                rule.Action == WfpFilterAction.Block)
            .All(static rule => rule.Weight > WfpRuleWeights.VerifiedCoreEgressPermit));
        Assert.HasCount(
            6,
            result.Rules.Where(static rule =>
                rule.Action == WfpFilterAction.Block &&
                rule.Conditions.Any(static condition => condition is WfpRemotePortCondition port &&
                    port.Port is 53 or 853) &&
                !rule.Conditions.OfType<WfpRemoteAddressCondition>().Any()));
        Assert.HasCount(
            1,
            result.Rules.Where(static rule =>
                rule.Group == WfpGuardGroup.GlobalCampusDnsGuard &&
                rule.Action == WfpFilterAction.Block &&
                rule.Conditions.OfType<WfpRemotePortCondition>().Single().Port == 443));
        Assert.HasCount(
            3,
            result.Rules.Where(static rule =>
                rule.Action == WfpFilterAction.Permit &&
                rule.Weight == WfpRuleWeights.CampusDnsPermit &&
                rule.Conditions.OfType<WfpApplicationCondition>().Single().Application.Equals(Broker)));
        Assert.HasCount(
            1,
            result.Rules.Where(static rule =>
                rule.Group == WfpGuardGroup.GlobalCampusDnsGuard &&
                rule.Action == WfpFilterAction.Permit &&
                rule.Conditions.OfType<WfpRemotePortCondition>().Single().Port == 443 &&
                rule.Conditions.OfType<WfpApplicationCondition>().Single().Application.Equals(Broker)));
    }

    [TestMethod]
    public void ServiceProbeGuardCreatesNoGeneralPermit()
    {
        var endpointOne = new WfpEndpointConstraint(
            WfpIpPrefix.Parse("198.51.100.10/32"),
            WfpIpProtocol.Tcp,
            443);
        var endpointTwo = new WfpEndpointConstraint(
            WfpIpPrefix.Parse("2001:db8::10/128"),
            WfpIpProtocol.Udp,
            443);
        var plan = new ServiceProbeGuardPlan(
            Service,
            [CampusOne],
            [CampusOne, CampusTwo],
            WfpCampusAuthorization.Denied,
            [
                new WfpProbePermit(CampusOne, endpointOne),
                new WfpProbePermit(CampusTwo, endpointTwo),
            ]);

        var result = WfpPolicyCompiler.CompileGuardSet(8, [plan]);

        Assert.HasCount(10, result.Rules);
        Assert.HasCount(8, result.Rules.Where(static rule =>
            rule.Action == WfpFilterAction.Block));
        var permits = result.Rules.Where(static rule =>
            rule.Action == WfpFilterAction.Permit).ToArray();
        Assert.HasCount(2, permits);
        Assert.IsTrue(permits.All(static rule =>
            rule.Weight == WfpRuleWeights.LinkLocalAndControlPermit &&
            rule.Conditions.OfType<WfpRemoteAddressCondition>().Count() == 1 &&
            rule.Conditions.OfType<WfpRemotePortCondition>().Count() == 1 &&
            rule.Conditions.OfType<WfpProtocolCondition>().Count() == 1));
        Assert.IsTrue(result.Rules
            .Where(static rule => rule.Action == WfpFilterAction.Block)
            .All(static rule =>
                rule.Conditions.OfType<WfpProtocolCondition>().Single().Protocol is
                    WfpIpProtocol.Tcp or WfpIpProtocol.Udp));
    }

    [TestMethod]
    public void ServiceProbeGuardAllowsEmptyPermitSetAndBlanketBlocks()
    {
        var plan = new ServiceProbeGuardPlan(
            Service,
            [CampusOne],
            [CampusOne, CampusTwo],
            WfpCampusAuthorization.Denied,
            []);

        var result = WfpPolicyCompiler.CompileGuardSet(8, [plan]);

        Assert.HasCount(8, result.Rules);
        Assert.IsTrue(result.Rules.All(static rule =>
            rule.Action == WfpFilterAction.Block &&
            rule.Conditions.OfType<WfpApplicationCondition>()
                .Single().Application.Equals(Service) &&
            rule.Conditions.OfType<WfpProtocolCondition>().Single().Protocol is
                WfpIpProtocol.Tcp or WfpIpProtocol.Udp));
        Assert.IsFalse(result.Rules.Any(static rule =>
            !rule.Conditions.OfType<WfpProtocolCondition>().Any()));
        Assert.IsFalse(result.Rules.Any(static rule =>
            rule.Action == WfpFilterAction.Permit));
    }

    [TestMethod]
    public void EmergencyGuardIsInterfaceIndependentAndBlocksSensitiveTraffic()
    {
        var dohV4 = Doh("198.51.100.53/32");
        var dohV6 = new WfpEndpointConstraint(
            WfpIpPrefix.Parse("2001:db8::53/128"),
            WfpIpProtocol.Udp,
            443);
        var linkLocalControl = new WfpEndpointConstraint(
            WfpIpPrefix.Parse("fe80::/10"),
            WfpIpProtocol.IcmpV6,
            remotePort: null);
        var plan = new WfpEmergencyGuardPlan(
            [CoreXray, CoreSingBox],
            Relay,
            Broker,
            Service,
            [dohV4, dohV6],
            [linkLocalControl]);

        var result = WfpPolicyCompiler.CompileEmergency(9, plan);

        Assert.IsNotEmpty(result.Rules);
        Assert.IsFalse(result.Rules.Any(static rule =>
            rule.Conditions.Any(static condition => condition is
                WfpInterfaceCondition or WfpNextHopInterfaceCondition)));
        foreach (var application in new[]
                 {
                     CoreXray,
                     CoreSingBox,
                     Relay,
                     Broker,
                     Service,
                 })
        {
            CollectionAssert.AreEquivalent(
                Enum.GetValues<WfpAddressFamily>(),
                result.Rules
                    .Where(rule =>
                        rule.Action == WfpFilterAction.Block &&
                        rule.Conditions.Contains(new WfpApplicationCondition(application)))
                    .Select(static rule => rule.AddressFamily)
                    .ToArray());
        }

        Assert.HasCount(
            1,
            result.Rules.Where(static rule =>
                rule.Group == WfpGuardGroup.GlobalCampusIpv6Guard &&
                rule.AddressFamily == WfpAddressFamily.IPv6 &&
                rule.Action == WfpFilterAction.Block &&
                rule.Conditions.Count == 0));
        Assert.HasCount(
            6,
            result.Rules.Where(static rule =>
                rule.Group == WfpGuardGroup.GlobalCampusDnsGuard &&
                rule.Action == WfpFilterAction.Block &&
                !rule.Conditions.OfType<WfpRemoteAddressCondition>().Any()));
        foreach (var endpoint in new[] { dohV4, dohV6 })
        {
            Assert.HasCount(
                1,
                result.Rules.Where(rule =>
                    rule.Group == WfpGuardGroup.GlobalCampusDnsGuard &&
                    rule.Action == WfpFilterAction.Block &&
                    rule.Conditions.Contains(
                        new WfpRemoteAddressCondition(endpoint.RemotePrefix)) &&
                    rule.Conditions.Contains(
                        new WfpProtocolCondition(endpoint.Protocol))));
        }

        Assert.HasCount(
            1,
            result.Rules.Where(static rule =>
                rule.Action == WfpFilterAction.Permit &&
                rule.Group == WfpGuardGroup.GlobalCampusIpv6Guard));
    }

    [TestMethod]
    public void ServiceProbeGuardRejectsEndpointOnUndeclaredInterface()
    {
        var plan = new ServiceProbeGuardPlan(
            Service,
            [CampusOne],
            [CampusOne],
            WfpCampusAuthorization.Denied,
            [new WfpProbePermit(
                CampusTwo,
                new WfpEndpointConstraint(
                    WfpIpPrefix.Parse("198.51.100.10/32"),
                    WfpIpProtocol.Tcp,
                    443))]);

        Assert.ThrowsExactly<WfpPolicyCompilationException>(() =>
            WfpPolicyCompiler.CompileGuardSet(1, [plan]));
    }

    [TestMethod]
    public void ServiceProbeGuardRejectsCampusIpv6WithoutAuthorization()
    {
        var ipv6Endpoint = new WfpEndpointConstraint(
            WfpIpPrefix.Parse("2001:db8::10/128"),
            WfpIpProtocol.Tcp,
            443);
        var denied = new ServiceProbeGuardPlan(
            Service,
            [CampusOne],
            [CampusOne],
            WfpCampusAuthorization.Denied,
            [new WfpProbePermit(CampusOne, ipv6Endpoint)]);
        var authorized = new ServiceProbeGuardPlan(
            Service,
            [CampusOne],
            [CampusOne],
            WfpCampusAuthorization.CurrentOutageAuthorized,
            [new WfpProbePermit(CampusOne, ipv6Endpoint)]);

        Assert.ThrowsExactly<WfpPolicyCompilationException>(() =>
            WfpPolicyCompiler.CompileGuardSet(1, [denied]));
        Assert.IsNotEmpty(WfpPolicyCompiler.CompileGuardSet(1, [authorized]).Rules);
    }

    [TestMethod]
    public void CompletePlanRejectsCampusInterfaceOrAuthorizationDisagreement()
    {
        var valid = CreateCompletePlan();
        var mismatchedInterfaces = new WfpPolicyPlan(
            valid.CoreCampusGuard,
            valid.RelayGuard,
            new DnsBrokerGuardPlan(
                Broker,
                [CampusTwo],
                WfpCampusAuthorization.Denied,
                CampusDnsEndpoints()),
            valid.GlobalCampusIpv6Guard,
            valid.GlobalCampusDnsGuard,
            valid.ServiceProbeGuard);
        var mismatchedAuthorization = new WfpPolicyPlan(
            new CoreCampusGuardPlan(
                [CoreXray],
                [CampusOne],
                WfpCampusAuthorization.CurrentOutageAuthorized),
            valid.RelayGuard,
            valid.DnsBrokerGuard,
            valid.GlobalCampusIpv6Guard,
            valid.GlobalCampusDnsGuard,
            valid.ServiceProbeGuard);

        Assert.ThrowsExactly<WfpPolicyCompilationException>(() =>
            WfpPolicyCompiler.Compile(1, mismatchedInterfaces));
        Assert.ThrowsExactly<WfpPolicyCompilationException>(() =>
            WfpPolicyCompiler.Compile(1, mismatchedAuthorization));
    }

    [TestMethod]
    public void CompletePlanUsesOnlyFixedDocumentedWeights()
    {
        var result = WfpPolicyCompiler.Compile(9, CreateCompletePlan());

        Assert.IsNotEmpty(result.Rules);
        Assert.IsTrue(result.Rules.All(static rule => WfpRuleWeights.IsDefined(rule.Weight)));
        Assert.IsFalse(result.Rules.Any(static rule =>
            rule.Action == WfpFilterAction.Permit && rule.Conditions.Count == 0));
        Assert.IsGreaterThan(
            WfpRuleWeights.GlobalSensitiveBlock,
            WfpRuleWeights.CampusDnsPermit);
        Assert.IsGreaterThan(
            WfpRuleWeights.ApplicationInterfaceBlock,
            WfpRuleWeights.GlobalSensitiveBlock);
    }

    [TestMethod]
    public void CompilerRejectsUnknownEnumsDuplicateGroupsAndMissingPlan()
    {
        var unknownMode = CreateRelayPlan(
            (WfpPolicyMode)999,
            WfpCampusAuthorization.Denied);
        var unknownAuthorization = new CoreCampusGuardPlan(
            [CoreXray],
            [CampusOne],
            (WfpCampusAuthorization)999);
        var duplicate = new CoreCampusGuardPlan(
            [CoreSingBox],
            [CampusOne],
            WfpCampusAuthorization.Denied);
        var unknownPlan = new UnknownGuardPlan();

        Assert.ThrowsExactly<WfpPolicyCompilationException>(() =>
            WfpPolicyCompiler.CompileGuardSet(1, [unknownMode]));
        Assert.ThrowsExactly<WfpPolicyCompilationException>(() =>
            WfpPolicyCompiler.CompileGuardSet(1, [unknownAuthorization]));
        Assert.ThrowsExactly<WfpPolicyCompilationException>(() =>
            WfpPolicyCompiler.CompileGuardSet(1, [duplicate, duplicate]));
        Assert.ThrowsExactly<WfpPolicyCompilationException>(() =>
            WfpPolicyCompiler.CompileGuardSet(1, [unknownPlan]));
        Assert.ThrowsExactly<WfpPolicyCompilationException>(() =>
            WfpPolicyCompiler.CompileGuardSet(1, Array.Empty<WfpGuardPlan>()));
    }

    [TestMethod]
    public void CompiledRuleRejectsUnknownWeightAndAddressFamilyMismatch()
    {
        Assert.ThrowsExactly<ArgumentException>(() => new WfpCompiledRule(
            Guid.NewGuid(),
            "bad weight",
            WfpGuardGroup.RelayGuard,
            WfpAddressFamily.IPv4,
            WfpFilterAction.Block,
            weight: 999,
            []));
        Assert.ThrowsExactly<ArgumentException>(() => new WfpCompiledRule(
            Guid.NewGuid(),
            "bad family",
            WfpGuardGroup.RelayGuard,
            WfpAddressFamily.IPv4,
            WfpFilterAction.Block,
            WfpRuleWeights.GlobalSensitiveBlock,
            [new WfpRemoteAddressCondition(WfpIpPrefix.Parse("2001:db8::/32"))]));
    }

    [TestMethod]
    public void CompiledRuleSetRejectsDuplicateFilterKeys()
    {
        var key = Guid.NewGuid();
        var first = new WfpCompiledRule(
            key,
            "first",
            WfpGuardGroup.CoreCampusGuard,
            WfpAddressFamily.IPv4,
            WfpFilterAction.Block,
            WfpRuleWeights.ApplicationInterfaceBlock,
            [new WfpInterfaceCondition(CampusOne)]);
        var second = new WfpCompiledRule(
            key,
            "second",
            WfpGuardGroup.CoreCampusGuard,
            WfpAddressFamily.IPv6,
            WfpFilterAction.Block,
            WfpRuleWeights.ApplicationInterfaceBlock,
            [new WfpInterfaceCondition(CampusOne)]);

        Assert.ThrowsExactly<ArgumentException>(() =>
            new WfpCompiledRuleSet(1, [first, second]));
    }

    private static RelayGuardPlan CreateRelayPlan(
        WfpPolicyMode mode,
        WfpCampusAuthorization authorization) => new(
        Relay,
        [CampusOne],
        authorization,
        mode,
        [WfpIpPrefix.Parse("172.16.0.0/16")],
        [Doh("1.1.1.1/32")]);

    private static WfpPolicyPlan CreateCompletePlan()
    {
        var campusDns = CampusDnsEndpoints();
        var probeEndpoint = new WfpEndpointConstraint(
            WfpIpPrefix.Parse("198.51.100.10/32"),
            WfpIpProtocol.Tcp,
            443);

        return new WfpPolicyPlan(
            new CoreCampusGuardPlan(
                [CoreXray, CoreSingBox],
                [CampusOne],
                WfpCampusAuthorization.Denied),
            CreateRelayPlan(WfpPolicyMode.Protected, WfpCampusAuthorization.Denied),
            new DnsBrokerGuardPlan(
                Broker,
                [CampusOne],
                WfpCampusAuthorization.Denied,
                campusDns),
            new GlobalCampusIpv6GuardPlan(
                [CampusOne],
                WfpCampusAuthorization.Denied,
                []),
            new GlobalCampusDnsGuardPlan(
                Broker,
                [CampusOne],
                WfpCampusAuthorization.Denied,
                campusDns,
                [Doh("1.1.1.1/32")]),
            new ServiceProbeGuardPlan(
                Service,
                [CampusOne],
                [CampusOne],
                WfpCampusAuthorization.Denied,
                [new WfpProbePermit(CampusOne, probeEndpoint)]));
    }

    private static WfpEndpointConstraint[] CampusDnsEndpoints() =>
    [
        new WfpEndpointConstraint(
            WfpIpPrefix.Parse("172.16.0.53/32"),
            WfpIpProtocol.Udp,
            53),
        new WfpEndpointConstraint(
            WfpIpPrefix.Parse("172.16.0.53/32"),
            WfpIpProtocol.Tcp,
            53),
    ];

    private static WfpEndpointConstraint Doh(string prefix) => new(
        WfpIpPrefix.Parse(prefix),
        WfpIpProtocol.Tcp,
        443);

    private sealed class UnknownGuardPlan : WfpGuardPlan
    {
        internal UnknownGuardPlan()
            : base(
                WfpGuardGroup.ServiceProbeGuard,
                [CampusOne],
                WfpCampusAuthorization.Denied)
        {
        }
    }
}
