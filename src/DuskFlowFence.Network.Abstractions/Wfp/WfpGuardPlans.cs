namespace DuskFlowFence.Network.Abstractions.Wfp;

public abstract class WfpGuardPlan
{
    protected WfpGuardPlan(
        WfpGuardGroup group,
        IEnumerable<WfpInterfaceLuid> campusInterfaces,
        WfpCampusAuthorization authorization)
    {
        Group = group;
        CampusInterfaces = WfpPlanValues.DistinctNonEmpty(
            campusInterfaces,
            nameof(campusInterfaces));
        Authorization = authorization;
    }

    public WfpGuardGroup Group { get; }

    public IReadOnlyList<WfpInterfaceLuid> CampusInterfaces { get; }

    public WfpCampusAuthorization Authorization { get; }
}

public sealed class CoreCampusGuardPlan : WfpGuardPlan
{
    public CoreCampusGuardPlan(
        IEnumerable<WfpApplicationPath> protectedCoreApplications,
        IEnumerable<WfpInterfaceLuid> campusInterfaces,
        WfpCampusAuthorization authorization,
        IEnumerable<WfpLocalEgressBinding>? permittedEgressBindings = null)
        : base(WfpGuardGroup.CoreCampusGuard, campusInterfaces, authorization)
    {
        ProtectedCoreApplications = WfpPlanValues.DistinctNonEmpty(
            protectedCoreApplications,
            nameof(protectedCoreApplications));
        PermittedEgressBindings = WfpPlanValues.Distinct(
            permittedEgressBindings ?? [],
            nameof(permittedEgressBindings));
    }

    public IReadOnlyList<WfpApplicationPath> ProtectedCoreApplications { get; }

    public IReadOnlyList<WfpLocalEgressBinding> PermittedEgressBindings { get; }
}

public sealed record WfpLocalEgressBinding
{
    public WfpLocalEgressBinding(
        WfpInterfaceLuid interfaceLuid,
        WfpIpPrefix localAddress)
    {
        ArgumentNullException.ThrowIfNull(localAddress);
        if (!localAddress.IsExactAddress)
        {
            throw new ArgumentException(
                "A verified local egress binding must use an exact source address.",
                nameof(localAddress));
        }

        InterfaceLuid = interfaceLuid;
        LocalAddress = localAddress;
    }

    public WfpInterfaceLuid InterfaceLuid { get; }

    public WfpIpPrefix LocalAddress { get; }
}

public sealed class RelayGuardPlan : WfpGuardPlan
{
    public RelayGuardPlan(
        WfpApplicationPath relayApplication,
        IEnumerable<WfpInterfaceLuid> campusInterfaces,
        WfpCampusAuthorization authorization,
        WfpPolicyMode mode,
        IEnumerable<WfpIpPrefix> campusInternalIpv4Prefixes,
        IEnumerable<WfpEndpointConstraint> knownDohEndpoints)
        : base(WfpGuardGroup.RelayGuard, campusInterfaces, authorization)
    {
        ArgumentNullException.ThrowIfNull(relayApplication);
        RelayApplication = relayApplication;
        Mode = mode;
        CampusInternalIpv4Prefixes = WfpPlanValues.Distinct(
            campusInternalIpv4Prefixes,
            nameof(campusInternalIpv4Prefixes));
        KnownDohEndpoints = WfpPlanValues.Distinct(
            knownDohEndpoints,
            nameof(knownDohEndpoints));
    }

    public WfpApplicationPath RelayApplication { get; }

    public WfpPolicyMode Mode { get; }

    public IReadOnlyList<WfpIpPrefix> CampusInternalIpv4Prefixes { get; }

    public IReadOnlyList<WfpEndpointConstraint> KnownDohEndpoints { get; }
}

public sealed class DnsBrokerGuardPlan : WfpGuardPlan
{
    public DnsBrokerGuardPlan(
        WfpApplicationPath dnsBrokerApplication,
        IEnumerable<WfpInterfaceLuid> campusInterfaces,
        WfpCampusAuthorization authorization,
        IEnumerable<WfpEndpointConstraint> campusDnsEndpoints)
        : base(WfpGuardGroup.DnsBrokerGuard, campusInterfaces, authorization)
    {
        ArgumentNullException.ThrowIfNull(dnsBrokerApplication);
        DnsBrokerApplication = dnsBrokerApplication;
        CampusDnsEndpoints = WfpPlanValues.Distinct(
            campusDnsEndpoints,
            nameof(campusDnsEndpoints));
    }

    public WfpApplicationPath DnsBrokerApplication { get; }

    public IReadOnlyList<WfpEndpointConstraint> CampusDnsEndpoints { get; }
}

public sealed class GlobalCampusIpv6GuardPlan : WfpGuardPlan
{
    public GlobalCampusIpv6GuardPlan(
        IEnumerable<WfpInterfaceLuid> campusInterfaces,
        WfpCampusAuthorization authorization,
        IEnumerable<WfpEndpointConstraint> verifiedLinkLocalControlEndpoints)
        : base(WfpGuardGroup.GlobalCampusIpv6Guard, campusInterfaces, authorization)
    {
        VerifiedLinkLocalControlEndpoints = WfpPlanValues.Distinct(
            verifiedLinkLocalControlEndpoints,
            nameof(verifiedLinkLocalControlEndpoints));
    }

    public IReadOnlyList<WfpEndpointConstraint> VerifiedLinkLocalControlEndpoints { get; }
}

public sealed class GlobalCampusDnsGuardPlan : WfpGuardPlan
{
    public GlobalCampusDnsGuardPlan(
        WfpApplicationPath dnsBrokerApplication,
        IEnumerable<WfpInterfaceLuid> campusInterfaces,
        WfpCampusAuthorization authorization,
        IEnumerable<WfpEndpointConstraint> campusDnsEndpoints,
        IEnumerable<WfpEndpointConstraint> knownDohEndpoints)
        : base(WfpGuardGroup.GlobalCampusDnsGuard, campusInterfaces, authorization)
    {
        ArgumentNullException.ThrowIfNull(dnsBrokerApplication);
        DnsBrokerApplication = dnsBrokerApplication;
        CampusDnsEndpoints = WfpPlanValues.Distinct(
            campusDnsEndpoints,
            nameof(campusDnsEndpoints));
        KnownDohEndpoints = WfpPlanValues.Distinct(
            knownDohEndpoints,
            nameof(knownDohEndpoints));
    }

    public WfpApplicationPath DnsBrokerApplication { get; }

    public IReadOnlyList<WfpEndpointConstraint> CampusDnsEndpoints { get; }

    public IReadOnlyList<WfpEndpointConstraint> KnownDohEndpoints { get; }
}

public sealed class ServiceProbeGuardPlan : WfpGuardPlan
{
    public ServiceProbeGuardPlan(
        WfpApplicationPath serviceApplication,
        IEnumerable<WfpInterfaceLuid> campusInterfaces,
        IEnumerable<WfpInterfaceLuid> probedInterfaces,
        WfpCampusAuthorization authorization,
        IEnumerable<WfpProbePermit> permittedProbeEndpoints)
        : base(
            WfpGuardGroup.ServiceProbeGuard,
            campusInterfaces,
            authorization)
    {
        ArgumentNullException.ThrowIfNull(serviceApplication);
        ServiceApplication = serviceApplication;
        ProbedInterfaces = WfpPlanValues.DistinctNonEmpty(
            probedInterfaces,
            nameof(probedInterfaces));
        PermittedProbeEndpoints = WfpPlanValues.Distinct(
            permittedProbeEndpoints,
            nameof(permittedProbeEndpoints));
    }

    public WfpApplicationPath ServiceApplication { get; }

    public IReadOnlyList<WfpInterfaceLuid> ProbedInterfaces { get; }

    public IReadOnlyList<WfpProbePermit> PermittedProbeEndpoints { get; }
}

/// <summary>
/// Describes a short-lived, interface-independent guard used while the network
/// topology is changing.  It deliberately has no interface inventory because
/// the change notification can precede discovery of a newly attached adapter.
/// </summary>
public sealed class WfpEmergencyGuardPlan
{
    public WfpEmergencyGuardPlan(
        IEnumerable<WfpApplicationPath> protectedCoreApplications,
        WfpApplicationPath relayApplication,
        WfpApplicationPath dnsBrokerApplication,
        WfpApplicationPath serviceApplication,
        IEnumerable<WfpEndpointConstraint> knownDohEndpoints,
        IEnumerable<WfpEndpointConstraint> verifiedLinkLocalControlEndpoints)
    {
        ArgumentNullException.ThrowIfNull(relayApplication);
        ArgumentNullException.ThrowIfNull(dnsBrokerApplication);
        ArgumentNullException.ThrowIfNull(serviceApplication);

        ProtectedCoreApplications = WfpPlanValues.DistinctNonEmpty(
            protectedCoreApplications,
            nameof(protectedCoreApplications));
        RelayApplication = relayApplication;
        DnsBrokerApplication = dnsBrokerApplication;
        ServiceApplication = serviceApplication;
        KnownDohEndpoints = WfpPlanValues.Distinct(
            knownDohEndpoints,
            nameof(knownDohEndpoints));
        VerifiedLinkLocalControlEndpoints = WfpPlanValues.Distinct(
            verifiedLinkLocalControlEndpoints,
            nameof(verifiedLinkLocalControlEndpoints));
    }

    public IReadOnlyList<WfpApplicationPath> ProtectedCoreApplications { get; }

    public WfpApplicationPath RelayApplication { get; }

    public WfpApplicationPath DnsBrokerApplication { get; }

    public WfpApplicationPath ServiceApplication { get; }

    public IReadOnlyList<WfpEndpointConstraint> KnownDohEndpoints { get; }

    public IReadOnlyList<WfpEndpointConstraint> VerifiedLinkLocalControlEndpoints { get; }
}

public sealed record WfpProbePermit
{
    public WfpProbePermit(
        WfpInterfaceLuid interfaceLuid,
        WfpEndpointConstraint endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        InterfaceLuid = interfaceLuid;
        Endpoint = endpoint;
    }

    public WfpInterfaceLuid InterfaceLuid { get; }

    public WfpEndpointConstraint Endpoint { get; }
}

public sealed class WfpPolicyPlan
{
    public WfpPolicyPlan(
        CoreCampusGuardPlan coreCampusGuard,
        RelayGuardPlan relayGuard,
        DnsBrokerGuardPlan dnsBrokerGuard,
        GlobalCampusIpv6GuardPlan globalCampusIpv6Guard,
        GlobalCampusDnsGuardPlan globalCampusDnsGuard,
        ServiceProbeGuardPlan serviceProbeGuard)
    {
        ArgumentNullException.ThrowIfNull(coreCampusGuard);
        ArgumentNullException.ThrowIfNull(relayGuard);
        ArgumentNullException.ThrowIfNull(dnsBrokerGuard);
        ArgumentNullException.ThrowIfNull(globalCampusIpv6Guard);
        ArgumentNullException.ThrowIfNull(globalCampusDnsGuard);
        ArgumentNullException.ThrowIfNull(serviceProbeGuard);

        CoreCampusGuard = coreCampusGuard;
        RelayGuard = relayGuard;
        DnsBrokerGuard = dnsBrokerGuard;
        GlobalCampusIpv6Guard = globalCampusIpv6Guard;
        GlobalCampusDnsGuard = globalCampusDnsGuard;
        ServiceProbeGuard = serviceProbeGuard;
    }

    public CoreCampusGuardPlan CoreCampusGuard { get; }

    public RelayGuardPlan RelayGuard { get; }

    public DnsBrokerGuardPlan DnsBrokerGuard { get; }

    public GlobalCampusIpv6GuardPlan GlobalCampusIpv6Guard { get; }

    public GlobalCampusDnsGuardPlan GlobalCampusDnsGuard { get; }

    public ServiceProbeGuardPlan ServiceProbeGuard { get; }

    public IReadOnlyList<WfpGuardPlan> Guards =>
    [
        CoreCampusGuard,
        RelayGuard,
        DnsBrokerGuard,
        GlobalCampusIpv6Guard,
        GlobalCampusDnsGuard,
        ServiceProbeGuard,
    ];
}

internal static class WfpPlanValues
{
    public static IReadOnlyList<T> DistinctNonEmpty<T>(
        IEnumerable<T> values,
        string parameterName)
        where T : notnull
    {
        var result = Distinct(values, parameterName);
        if (result.Count == 0)
        {
            throw new ArgumentException(
                "At least one value is required for a fail-closed WFP plan.",
                parameterName);
        }

        return result;
    }

    public static IReadOnlyList<T> Distinct<T>(
        IEnumerable<T> values,
        string parameterName)
        where T : notnull
    {
        ArgumentNullException.ThrowIfNull(values, parameterName);

        var materialized = values.ToArray();
        if (materialized.Any(static value => value is null))
        {
            throw new ArgumentException("A WFP plan cannot contain null values.", parameterName);
        }

        return Array.AsReadOnly(materialized.Distinct().ToArray());
    }
}
