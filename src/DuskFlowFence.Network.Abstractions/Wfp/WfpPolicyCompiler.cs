namespace DuskFlowFence.Network.Abstractions.Wfp;

public sealed class WfpPolicyCompilationException : Exception
{
    public WfpPolicyCompilationException(string message)
        : base(message)
    {
    }
}

public static class WfpPolicyCompiler
{
    public static WfpCompiledRuleSet Compile(long generation, WfpPolicyPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ValidateCompletePlan(plan);
        return CompileGuardSet(generation, plan.Guards);
    }

    public static WfpCompiledRuleSet CompileEmergency(
        long generation,
        WfpEmergencyGuardPlan plan)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(generation);
        ArgumentNullException.ThrowIfNull(plan);
        ValidateDohEndpoints(plan.KnownDohEndpoints);
        ValidateLinkLocalControlEndpoints(plan.VerifiedLinkLocalControlEndpoints);

        var rules = new List<WfpCompiledRule>();
        foreach (var application in plan.ProtectedCoreApplications)
        {
            AddInterfaceIndependentApplicationBlocks(
                rules,
                WfpGuardGroup.CoreCampusGuard,
                application,
                "Emergency block protected core");
        }

        AddInterfaceIndependentApplicationBlocks(
            rules,
            WfpGuardGroup.RelayGuard,
            plan.RelayApplication,
            "Emergency block Relay");
        AddInterfaceIndependentApplicationBlocks(
            rules,
            WfpGuardGroup.DnsBrokerGuard,
            plan.DnsBrokerApplication,
            "Emergency block DNS Broker");
        AddInterfaceIndependentApplicationBlocks(
            rules,
            WfpGuardGroup.ServiceProbeGuard,
            plan.ServiceApplication,
            "Emergency block service");

        AddRule(
            rules,
            WfpGuardGroup.GlobalCampusIpv6Guard,
            WfpAddressFamily.IPv6,
            WfpFilterAction.Block,
            WfpRuleWeights.GlobalSensitiveBlock,
            "Emergency block all IPv6");
        foreach (var endpoint in plan.VerifiedLinkLocalControlEndpoints)
        {
            AddEndpointRule(
                rules,
                WfpGuardGroup.GlobalCampusIpv6Guard,
                interfaceLuid: null,
                application: null,
                endpoint,
                WfpFilterAction.Permit,
                WfpRuleWeights.LinkLocalAndControlPermit,
                "Emergency permit verified IPv6 link-local control");
        }

        AddDnsPortBlocks(
            rules,
            WfpGuardGroup.GlobalCampusDnsGuard,
            interfaceLuid: null,
            application: null,
            WfpRuleWeights.GlobalSensitiveBlock);
        AddKnownDohBlocks(
            rules,
            WfpGuardGroup.GlobalCampusDnsGuard,
            interfaceLuid: null,
            application: null,
            plan.KnownDohEndpoints,
            WfpRuleWeights.GlobalSensitiveBlock);

        return new WfpCompiledRuleSet(generation, rules);
    }

    internal static WfpCompiledRuleSet CompileGuardSet(
        long generation,
        IEnumerable<WfpGuardPlan> guardPlans)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(generation);

        ArgumentNullException.ThrowIfNull(guardPlans);
        var plans = guardPlans.ToArray();
        if (plans.Length == 0 || plans.Any(static plan => plan is null))
        {
            throw new WfpPolicyCompilationException(
                "At least one concrete guard plan is required; an absent plan is not permission to allow traffic.");
        }

        if (plans.GroupBy(static plan => plan.Group).Any(static group => group.Count() != 1))
        {
            throw new WfpPolicyCompilationException("A guard group may appear only once in a rule set.");
        }

        var rules = new List<WfpCompiledRule>();
        foreach (var plan in plans)
        {
            ValidateKnownValues(plan);
            switch (plan)
            {
                case CoreCampusGuardPlan core:
                    CompileCoreCampusGuard(core, rules);
                    break;
                case RelayGuardPlan relay:
                    CompileRelayGuard(relay, rules);
                    break;
                case DnsBrokerGuardPlan dnsBroker:
                    CompileDnsBrokerGuard(dnsBroker, rules);
                    break;
                case GlobalCampusIpv6GuardPlan ipv6:
                    CompileGlobalCampusIpv6Guard(ipv6, rules);
                    break;
                case GlobalCampusDnsGuardPlan dns:
                    CompileGlobalCampusDnsGuard(dns, rules);
                    break;
                case ServiceProbeGuardPlan probe:
                    CompileServiceProbeGuard(probe, rules);
                    break;
                default:
                    throw new WfpPolicyCompilationException(
                        $"Unknown guard plan type '{plan.GetType().FullName}' was rejected.");
            }
        }

        return new WfpCompiledRuleSet(generation, rules);
    }

    private static void ValidateCompletePlan(WfpPolicyPlan plan)
    {
        var expectedCampusInterfaces = plan.CoreCampusGuard.CampusInterfaces
            .OrderBy(static luid => luid.Value)
            .ToArray();

        foreach (var guard in plan.Guards)
        {
            var actual = guard.CampusInterfaces.OrderBy(static luid => luid.Value).ToArray();
            if (!expectedCampusInterfaces.SequenceEqual(actual))
            {
                throw new WfpPolicyCompilationException(
                    $"Campus interface sets disagree between CoreCampusGuard and {guard.Group}.");
            }
        }

        var expectedAuthorization = plan.RelayGuard.Mode == WfpPolicyMode.CampusOverride
            ? WfpCampusAuthorization.CurrentOutageAuthorized
            : WfpCampusAuthorization.Denied;

        foreach (var guard in plan.Guards)
        {
            if (guard.Authorization != expectedAuthorization)
            {
                throw new WfpPolicyCompilationException(
                    "Campus override authorization is inconsistent across WFP guard groups.");
            }
        }
    }

    private static void ValidateKnownValues(WfpGuardPlan plan)
    {
        if (!Enum.IsDefined(plan.Group) || !Enum.IsDefined(plan.Authorization))
        {
            throw new WfpPolicyCompilationException(
                $"{plan.GetType().Name} contains an unknown group or authorization value.");
        }

        if (plan is RelayGuardPlan relay && !Enum.IsDefined(relay.Mode))
        {
            throw new WfpPolicyCompilationException("RelayGuard contains an unknown protection mode.");
        }
    }

    private static void CompileCoreCampusGuard(
        CoreCampusGuardPlan plan,
        ICollection<WfpCompiledRule> rules)
    {
        var permittedInterfaces = plan.PermittedEgressBindings
            .Select(static binding => binding.InterfaceLuid)
            .ToHashSet();
        var campusInterfaces = plan.CampusInterfaces.ToHashSet();
        var bindingTargetsCampus = permittedInterfaces.Overlaps(campusInterfaces);
        if ((IsAuthorized(plan.Authorization) &&
             !permittedInterfaces.IsSubsetOf(campusInterfaces)) ||
            (!IsAuthorized(plan.Authorization) && bindingTargetsCampus))
        {
            throw new WfpPolicyCompilationException(
                "Core egress permits do not match the explicit campus authorization state.");
        }

        foreach (var application in plan.ProtectedCoreApplications)
        {
            AddInterfaceIndependentApplicationBlocks(
                rules,
                plan.Group,
                application,
                "Block protected core outside verified egress",
                WfpRuleWeights.ApplicationInterfaceBlock);

            foreach (var binding in plan.PermittedEgressBindings)
            {
                AddRule(
                    rules,
                    plan.Group,
                    binding.LocalAddress.AddressFamily,
                    WfpFilterAction.Permit,
                    WfpRuleWeights.VerifiedCoreEgressPermit,
                    $"Permit protected core on verified {binding.LocalAddress.AddressFamily} egress",
                    new WfpApplicationCondition(application),
                    new WfpInterfaceCondition(binding.InterfaceLuid),
                    new WfpNextHopInterfaceCondition(binding.InterfaceLuid),
                    new WfpLocalAddressCondition(binding.LocalAddress));
            }
        }
    }

    private static void CompileRelayGuard(
        RelayGuardPlan plan,
        ICollection<WfpCompiledRule> rules)
    {
        ValidateRelayInputs(plan);
        if (plan.Mode == WfpPolicyMode.CampusOverride)
        {
            if (!IsAuthorized(plan.Authorization))
            {
                throw new WfpPolicyCompilationException(
                    "RelayGuard cannot enter CampusOverride without current-outage authorization.");
            }

            return;
        }

        if (IsAuthorized(plan.Authorization))
        {
            throw new WfpPolicyCompilationException(
                "RelayGuard authorization is only valid in CampusOverride.");
        }

        foreach (var interfaceLuid in plan.CampusInterfaces)
        {
            AddRule(
                rules,
                plan.Group,
                WfpAddressFamily.IPv6,
                WfpFilterAction.Block,
                WfpRuleWeights.GlobalSensitiveBlock,
                "Block Relay IPv6 on campus",
                new WfpApplicationCondition(plan.RelayApplication),
                new WfpNextHopInterfaceCondition(interfaceLuid));

            AddDnsPortBlocks(
                rules,
                plan.Group,
                interfaceLuid,
                plan.RelayApplication,
                WfpRuleWeights.ApplicationSensitiveBlock);

            AddKnownDohBlocks(
                rules,
                plan.Group,
                interfaceLuid,
                plan.RelayApplication,
                plan.KnownDohEndpoints,
                WfpRuleWeights.ApplicationSensitiveBlock);

            if (plan.Mode is
                WfpPolicyMode.Arming or
                WfpPolicyMode.CampusPublicDegraded or
                WfpPolicyMode.NodeFaultBlocked or
                WfpPolicyMode.ConflictBlocked)
            {
                AddRule(
                    rules,
                    plan.Group,
                    WfpAddressFamily.IPv4,
                    WfpFilterAction.Block,
                    WfpRuleWeights.ApplicationInterfaceBlock,
                    "Block Relay public IPv4 on campus",
                    new WfpApplicationCondition(plan.RelayApplication),
                    new WfpNextHopInterfaceCondition(interfaceLuid));
            }

            if (plan.Mode == WfpPolicyMode.CampusPublicDegraded)
            {
                foreach (var prefix in plan.CampusInternalIpv4Prefixes)
                {
                    AddRule(
                        rules,
                        plan.Group,
                        WfpAddressFamily.IPv4,
                        WfpFilterAction.Permit,
                        WfpRuleWeights.CampusInternalPrefixPermit,
                        "Permit Relay campus-internal IPv4",
                        new WfpApplicationCondition(plan.RelayApplication),
                        new WfpNextHopInterfaceCondition(interfaceLuid),
                        new WfpRemoteAddressCondition(prefix));
                }
            }
        }
    }

    private static void CompileDnsBrokerGuard(
        DnsBrokerGuardPlan plan,
        ICollection<WfpCompiledRule> rules)
    {
        ValidateCampusDnsEndpoints(plan.CampusDnsEndpoints);
        if (IsAuthorized(plan.Authorization))
        {
            return;
        }

        foreach (var interfaceLuid in plan.CampusInterfaces)
        {
            foreach (var family in Enum.GetValues<WfpAddressFamily>())
            {
                AddRule(
                    rules,
                    plan.Group,
                    family,
                    WfpFilterAction.Block,
                    WfpRuleWeights.ApplicationInterfaceBlock,
                    $"Restrict DNS Broker on campus {family}",
                    new WfpApplicationCondition(plan.DnsBrokerApplication),
                    new WfpNextHopInterfaceCondition(interfaceLuid));
            }
        }
    }

    private static void CompileGlobalCampusIpv6Guard(
        GlobalCampusIpv6GuardPlan plan,
        ICollection<WfpCompiledRule> rules)
    {
        ValidateLinkLocalControlEndpoints(plan.VerifiedLinkLocalControlEndpoints);
        if (IsAuthorized(plan.Authorization))
        {
            return;
        }

        foreach (var interfaceLuid in plan.CampusInterfaces)
        {
            AddRule(
                rules,
                plan.Group,
                WfpAddressFamily.IPv6,
                WfpFilterAction.Block,
                WfpRuleWeights.GlobalSensitiveBlock,
                "Block global campus IPv6",
                new WfpNextHopInterfaceCondition(interfaceLuid));

            foreach (var endpoint in plan.VerifiedLinkLocalControlEndpoints)
            {
                AddEndpointRule(
                    rules,
                    plan.Group,
                    interfaceLuid,
                    application: null,
                    endpoint,
                    WfpFilterAction.Permit,
                    WfpRuleWeights.LinkLocalAndControlPermit,
                    "Permit verified IPv6 link-local control");
            }
        }
    }

    private static void CompileGlobalCampusDnsGuard(
        GlobalCampusDnsGuardPlan plan,
        ICollection<WfpCompiledRule> rules)
    {
        ValidateCampusDnsEndpoints(plan.CampusDnsEndpoints);
        ValidateDohEndpoints(plan.KnownDohEndpoints);

        foreach (var interfaceLuid in plan.CampusInterfaces)
        {
            AddDnsPortBlocks(
                rules,
                plan.Group,
                interfaceLuid,
                application: null,
                WfpRuleWeights.GlobalSensitiveBlock);
            AddKnownDohBlocks(
                rules,
                plan.Group,
                interfaceLuid,
                application: null,
                plan.KnownDohEndpoints,
                WfpRuleWeights.GlobalSensitiveBlock);

            foreach (var endpoint in plan.CampusDnsEndpoints)
            {
                AddEndpointRule(
                    rules,
                    plan.Group,
                    interfaceLuid,
                    plan.DnsBrokerApplication,
                    endpoint,
                    WfpFilterAction.Permit,
                    WfpRuleWeights.CampusDnsPermit,
                    "Permit DNS Broker to exact campus DNS");
            }

            if (!IsAuthorized(plan.Authorization))
            {
                continue;
            }

            foreach (var endpoint in plan.KnownDohEndpoints)
            {
                AddEndpointRule(
                    rules,
                    plan.Group,
                    interfaceLuid,
                    plan.DnsBrokerApplication,
                    endpoint,
                    WfpFilterAction.Permit,
                    WfpRuleWeights.CampusDnsPermit,
                    "Permit DNS Broker to authorized campus encrypted DNS");
            }
        }
    }

    private static void CompileServiceProbeGuard(
        ServiceProbeGuardPlan plan,
        ICollection<WfpCompiledRule> rules)
    {
        var permittedInterfaces = plan.PermittedProbeEndpoints
            .Select(static permit => permit.InterfaceLuid)
            .Distinct()
            .ToHashSet();
        if (!permittedInterfaces.IsSubsetOf(plan.ProbedInterfaces))
        {
            throw new WfpPolicyCompilationException(
                "Every ServiceProbe endpoint must belong to a declared probed interface.");
        }

        if (!IsAuthorized(plan.Authorization) &&
            plan.PermittedProbeEndpoints.Any(permit =>
                plan.CampusInterfaces.Contains(permit.InterfaceLuid) &&
                permit.Endpoint.RemotePrefix.AddressFamily == WfpAddressFamily.IPv6))
        {
            throw new WfpPolicyCompilationException(
                "Service probes cannot permit IPv6 on a campus interface without current-outage authorization.");
        }

        foreach (var interfaceLuid in plan.ProbedInterfaces)
        {
            foreach (var family in Enum.GetValues<WfpAddressFamily>())
            {
                foreach (var protocol in new[] { WfpIpProtocol.Tcp, WfpIpProtocol.Udp })
                {
                    AddRule(
                        rules,
                        plan.Group,
                        family,
                        WfpFilterAction.Block,
                        WfpRuleWeights.ApplicationInterfaceBlock,
                        $"Restrict service {protocol} probe on {family}",
                        new WfpApplicationCondition(plan.ServiceApplication),
                        new WfpNextHopInterfaceCondition(interfaceLuid),
                        new WfpProtocolCondition(protocol));
                }
            }
        }

        foreach (var permit in plan.PermittedProbeEndpoints)
        {
            AddEndpointRule(
                rules,
                plan.Group,
                permit.InterfaceLuid,
                plan.ServiceApplication,
                permit.Endpoint,
                WfpFilterAction.Permit,
                WfpRuleWeights.LinkLocalAndControlPermit,
                "Permit exact service probe endpoint");
        }
    }

    private static void AddInterfaceIndependentApplicationBlocks(
        ICollection<WfpCompiledRule> rules,
        WfpGuardGroup group,
        WfpApplicationPath application,
        string name,
        ulong weight = WfpRuleWeights.ApplicationSensitiveBlock)
    {
        foreach (var family in Enum.GetValues<WfpAddressFamily>())
        {
            AddRule(
                rules,
                group,
                family,
                WfpFilterAction.Block,
                weight,
                $"{name} on {family}",
                new WfpApplicationCondition(application));
        }
    }

    private static void AddDnsPortBlocks(
        ICollection<WfpCompiledRule> rules,
        WfpGuardGroup group,
        WfpInterfaceLuid? interfaceLuid,
        WfpApplicationPath? application,
        ulong weight)
    {
        foreach (var family in Enum.GetValues<WfpAddressFamily>())
        {
            AddPortRule(
                rules,
                group,
                family,
                interfaceLuid,
                application,
                WfpIpProtocol.Udp,
                53,
                weight);
            AddPortRule(
                rules,
                group,
                family,
                interfaceLuid,
                application,
                WfpIpProtocol.Tcp,
                53,
                weight);
            AddPortRule(
                rules,
                group,
                family,
                interfaceLuid,
                application,
                WfpIpProtocol.Tcp,
                853,
                weight);
        }
    }

    private static void AddPortRule(
        ICollection<WfpCompiledRule> rules,
        WfpGuardGroup group,
        WfpAddressFamily family,
        WfpInterfaceLuid? interfaceLuid,
        WfpApplicationPath? application,
        WfpIpProtocol protocol,
        ushort port,
        ulong weight)
    {
        var conditions = new List<WfpCondition>();
        if (application is not null)
        {
            conditions.Add(new WfpApplicationCondition(application));
        }

        if (interfaceLuid is { } constrainedInterface)
        {
            conditions.Add(new WfpNextHopInterfaceCondition(constrainedInterface));
        }

        conditions.Add(new WfpProtocolCondition(protocol));
        conditions.Add(new WfpRemotePortCondition(port));

        AddRule(
            rules,
            group,
            family,
            WfpFilterAction.Block,
            weight,
            $"Block campus {protocol}/{port} on {family}",
            conditions.ToArray());
    }

    private static void AddKnownDohBlocks(
        ICollection<WfpCompiledRule> rules,
        WfpGuardGroup group,
        WfpInterfaceLuid? interfaceLuid,
        WfpApplicationPath? application,
        IEnumerable<WfpEndpointConstraint> endpoints,
        ulong weight)
    {
        foreach (var endpoint in endpoints)
        {
            AddEndpointRule(
                rules,
                group,
                interfaceLuid,
                application,
                endpoint,
                WfpFilterAction.Block,
                weight,
                "Block known DoH endpoint on campus");
        }
    }

    private static void AddEndpointRule(
        ICollection<WfpCompiledRule> rules,
        WfpGuardGroup group,
        WfpInterfaceLuid? interfaceLuid,
        WfpApplicationPath? application,
        WfpEndpointConstraint endpoint,
        WfpFilterAction action,
        ulong weight,
        string name)
    {
        var conditions = new List<WfpCondition>();
        if (application is not null)
        {
            conditions.Add(new WfpApplicationCondition(application));
        }

        if (interfaceLuid is { } constrainedInterface)
        {
            conditions.Add(new WfpNextHopInterfaceCondition(constrainedInterface));
        }

        conditions.Add(new WfpRemoteAddressCondition(endpoint.RemotePrefix));
        conditions.Add(new WfpProtocolCondition(endpoint.Protocol));
        if (endpoint.RemotePort is { } remotePort)
        {
            conditions.Add(new WfpRemotePortCondition(remotePort));
        }

        AddRule(
            rules,
            group,
            endpoint.RemotePrefix.AddressFamily,
            action,
            weight,
            name,
            conditions.ToArray());
    }

    private static void AddRule(
        ICollection<WfpCompiledRule> rules,
        WfpGuardGroup group,
        WfpAddressFamily family,
        WfpFilterAction action,
        ulong weight,
        string name,
        params WfpCondition[] conditions)
    {
        rules.Add(new WfpCompiledRule(
            Guid.NewGuid(),
            name,
            group,
            family,
            action,
            weight,
            conditions));
    }

    private static bool IsAuthorized(WfpCampusAuthorization authorization) =>
        authorization switch
        {
            WfpCampusAuthorization.Denied => false,
            WfpCampusAuthorization.CurrentOutageAuthorized => true,
            _ => throw new WfpPolicyCompilationException(
                "An unknown campus authorization value was rejected."),
        };

    private static void ValidateRelayInputs(RelayGuardPlan plan)
    {
        if (!Enum.IsDefined(plan.Mode))
        {
            throw new WfpPolicyCompilationException("RelayGuard mode is unknown.");
        }

        if (plan.CampusInternalIpv4Prefixes.Any(static prefix =>
                prefix.AddressFamily != WfpAddressFamily.IPv4))
        {
            throw new WfpPolicyCompilationException(
                "Relay campus-internal permits must be IPv4 because global IPv6 has priority.");
        }

        ValidateDohEndpoints(plan.KnownDohEndpoints);
    }

    private static void ValidateCampusDnsEndpoints(
        IEnumerable<WfpEndpointConstraint> endpoints)
    {
        foreach (var endpoint in endpoints)
        {
            if (endpoint.RemotePrefix.AddressFamily != WfpAddressFamily.IPv4 ||
                !endpoint.RemotePrefix.IsExactAddress ||
                endpoint.RemotePort != 53 ||
                endpoint.Protocol is not (WfpIpProtocol.Tcp or WfpIpProtocol.Udp))
            {
                throw new WfpPolicyCompilationException(
                    "Campus DNS permits must be exact IPv4 TCP/UDP port 53 endpoints.");
            }
        }
    }

    private static void ValidateDohEndpoints(IEnumerable<WfpEndpointConstraint> endpoints)
    {
        foreach (var endpoint in endpoints)
        {
            if (endpoint.Protocol is not (WfpIpProtocol.Tcp or WfpIpProtocol.Udp)
                || endpoint.RemotePort != 443)
            {
                throw new WfpPolicyCompilationException(
                    "Known DoH endpoints must use TCP or UDP port 443.");
            }
        }
    }

    private static void ValidateLinkLocalControlEndpoints(
        IEnumerable<WfpEndpointConstraint> endpoints)
    {
        foreach (var endpoint in endpoints)
        {
            var bytes = endpoint.RemotePrefix.NetworkAddress.GetAddressBytes();
            var isLinkLocalUnicast = bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80;
            var isLinkLocalMulticast = bytes[0] == 0xFF && (bytes[1] & 0x0F) == 0x02;
            if (endpoint.RemotePrefix.AddressFamily != WfpAddressFamily.IPv6 ||
                endpoint.Protocol != WfpIpProtocol.IcmpV6 ||
                endpoint.RemotePort is not null ||
                (!isLinkLocalUnicast && !isLinkLocalMulticast))
            {
                throw new WfpPolicyCompilationException(
                    "IPv6 control permits are limited to ICMPv6 link-local unicast or multicast prefixes.");
            }
        }
    }
}
