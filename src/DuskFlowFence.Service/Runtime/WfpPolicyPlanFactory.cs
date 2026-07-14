using System.Net;
using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;
using DuskFlowFence.Network.Abstractions.Wfp;

namespace DuskFlowFence.Service.Runtime;

public sealed record ProtectionExecutablePaths(
    string Service,
    string DnsBroker,
    string DirectRelay,
    string CoreShim);

public sealed class WfpPolicyPlanFactory
{
    private readonly ProtectionExecutablePaths _executables;

    public WfpPolicyPlanFactory(ProtectionExecutablePaths executables)
    {
        _executables = executables
            ?? throw new ArgumentNullException(nameof(executables));
    }

    public WfpCompiledRuleSet CompileArming(
        PolicySnapshot snapshot,
        DuskFlowFenceSettings settings,
        RuntimeObservation observation,
        IEnumerable<string>? additionalProtectedCorePaths = null)
    {
        return WfpPolicyCompiler.Compile(
            snapshot.Generation,
            CreatePlan(
                snapshot,
                settings,
                observation,
                WfpPolicyMode.Arming,
                WfpCampusAuthorization.Denied,
                additionalProtectedCorePaths));
    }

    public WfpCompiledRuleSet CompileTarget(
        PolicySnapshot snapshot,
        DuskFlowFenceSettings settings,
        RuntimeObservation observation,
        IEnumerable<string>? additionalProtectedCorePaths = null)
    {
        var mode = snapshot.State switch
        {
            ProtectionState.Protected => WfpPolicyMode.Protected,
            ProtectionState.CampusPublicDegraded =>
                WfpPolicyMode.CampusPublicDegraded,
            ProtectionState.MobileLostBlocked => WfpPolicyMode.MobileLostBlocked,
            ProtectionState.CampusOverride => WfpPolicyMode.CampusOverride,
            ProtectionState.NodeFaultBlocked => WfpPolicyMode.NodeFaultBlocked,
            ProtectionState.ConflictBlocked => WfpPolicyMode.ConflictBlocked,
            _ => WfpPolicyMode.Arming,
        };
        var authorization = snapshot.State == ProtectionState.CampusOverride
            ? WfpCampusAuthorization.CurrentOutageAuthorized
            : WfpCampusAuthorization.Denied;
        return WfpPolicyCompiler.Compile(
            snapshot.Generation,
            CreatePlan(
                snapshot,
                settings,
                observation,
                mode,
                authorization,
                additionalProtectedCorePaths));
    }

    public WfpCompiledRuleSet CompileRecoveryGuard(
        long generation,
        DuskFlowFenceSettings settings,
        IEnumerable<string> protectedCorePaths)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(protectedCorePaths);
        return WfpPolicyCompiler.CompileEmergency(
            generation,
            new WfpEmergencyGuardPlan(
                protectedCorePaths
                    .Select(static path => new WfpApplicationPath(path))
                    .Distinct(),
                new WfpApplicationPath(_executables.DirectRelay),
                new WfpApplicationPath(_executables.DnsBroker),
                new WfpApplicationPath(_executables.Service),
                GetDohEndpoints(settings),
                GetVerifiedIpv6ControlEndpoints()));
    }

    private WfpPolicyPlan CreatePlan(
        PolicySnapshot snapshot,
        DuskFlowFenceSettings settings,
        RuntimeObservation observation,
        WfpPolicyMode mode,
        WfpCampusAuthorization authorization,
        IEnumerable<string>? additionalProtectedCorePaths)
    {
        var campusLuids = snapshot.Network.CampusInterfaces
            .Select(static item => new WfpInterfaceLuid(item.Id.InterfaceLuid))
            .ToArray();
        if (campusLuids.Length == 0)
        {
            throw new WfpPolicyCompilationException(
                "A campus interface is required before a protection guard can be compiled.");
        }

        var guardedLuids = mode == WfpPolicyMode.ConflictBlocked
            ? snapshot.Network.Interfaces
                .Where(IsActivePhysicalInterface)
                .Select(static item => new WfpInterfaceLuid(item.Id.InterfaceLuid))
                .Concat(campusLuids)
                .Distinct()
                .ToArray()
            : campusLuids;

        var probedLuids = snapshot.Network.Interfaces
            .Where(IsActivePhysicalInterface)
            .Select(static item => new WfpInterfaceLuid(item.Id.InterfaceLuid))
            .Distinct()
            .ToArray();
        var campusDns = GetCampusDnsEndpoints(snapshot);
        var doh = GetDohEndpoints(settings);
        var protectedCorePaths = V2rayNProtectedCorePathSet
            .Create(observation, additionalProtectedCorePaths)
            .Select(static path => new WfpApplicationPath(path))
            .ToArray();
        return new WfpPolicyPlan(
            new CoreCampusGuardPlan(
                protectedCorePaths,
                guardedLuids,
                authorization,
                GetCoreEgressBindings(snapshot, mode, authorization)),
            new RelayGuardPlan(
                new WfpApplicationPath(_executables.DirectRelay),
                guardedLuids,
                authorization,
                mode,
                GetCampusInternalIpv4Prefixes(snapshot, settings),
                doh),
            new DnsBrokerGuardPlan(
                new WfpApplicationPath(_executables.DnsBroker),
                guardedLuids,
                authorization,
                campusDns),
            new GlobalCampusIpv6GuardPlan(
                guardedLuids,
                authorization,
                GetVerifiedIpv6ControlEndpoints()),
            new GlobalCampusDnsGuardPlan(
                new WfpApplicationPath(_executables.DnsBroker),
                guardedLuids,
                authorization,
                campusDns,
                doh),
            new ServiceProbeGuardPlan(
                new WfpApplicationPath(_executables.Service),
                guardedLuids,
                probedLuids,
                authorization,
                []));
    }

    private static bool IsActivePhysicalInterface(InterfaceClassification item)
    {
        var snapshot = item.Facts.Snapshot;
        return item.IsLinkActive
            && item.Id.InterfaceLuid != 0
            && !snapshot.IsTunInterface
            && !snapshot.IsVpnInterface
            && snapshot.MediaType is
                NetworkMediaType.Unknown or
                NetworkMediaType.Ethernet or
                NetworkMediaType.WiFi or
                NetworkMediaType.UsbTethering;
    }

    private static WfpLocalEgressBinding[] GetCoreEgressBindings(
        PolicySnapshot snapshot,
        WfpPolicyMode mode,
        WfpCampusAuthorization authorization)
    {
        InterfaceClassification? selected = snapshot.Traffic.ProxyAndNode.Action switch
        {
            TrafficAction.UseSelectedMobile => snapshot.Network.SelectedMobileInterface,
            TrafficAction.UseCampus
                when mode == WfpPolicyMode.CampusOverride &&
                     authorization == WfpCampusAuthorization.CurrentOutageAuthorized =>
                snapshot.Network.SelectedCampusInterface,
            _ => null,
        };
        if (selected is null ||
            snapshot.Traffic.ProxyAndNode.InterfaceId != selected.Id)
        {
            return [];
        }

        var luid = new WfpInterfaceLuid(selected.Id.InterfaceLuid);
        return selected.Facts.Snapshot.Ipv4Addresses
            .Concat(selected.Facts.Snapshot.Ipv6Addresses)
            .Select(static value => IPAddress.TryParse(value, out var address) ? address : null)
            .Where(static address => address is not null && IsUsableUnicastSource(address))
            .Select(address => new WfpLocalEgressBinding(
                luid,
                WfpIpPrefix.Exact(address!)))
            .Distinct()
            .ToArray();
    }

    private static bool IsUsableUnicastSource(IPAddress address)
    {
        if (IPAddress.IsLoopback(address) ||
            address.Equals(IPAddress.Any) ||
            address.Equals(IPAddress.IPv6Any) ||
            address.IsIPv6Multicast ||
            address.IsIPv6LinkLocal)
        {
            return false;
        }

        var bytes = address.GetAddressBytes();
        return address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
            bytes[0] != 169 || bytes[1] != 254;
    }

    private static WfpEndpointConstraint[] GetCampusDnsEndpoints(
        PolicySnapshot snapshot)
    {
        return snapshot.Network.CampusInterfaces
            .SelectMany(static item => item.Facts.Snapshot.DhcpDnsServers)
            .Select(IPAddress.Parse)
            .Distinct()
            .SelectMany(static address => new[]
            {
                new WfpEndpointConstraint(
                    WfpIpPrefix.Exact(address),
                    WfpIpProtocol.Udp,
                    53),
                new WfpEndpointConstraint(
                    WfpIpPrefix.Exact(address),
                    WfpIpProtocol.Tcp,
                    53),
            })
            .ToArray();
    }

    private static WfpEndpointConstraint[] GetVerifiedIpv6ControlEndpoints() =>
    [
        new WfpEndpointConstraint(
            WfpIpPrefix.Parse("fe80::/10"),
            WfpIpProtocol.IcmpV6,
            remotePort: null),
        new WfpEndpointConstraint(
            WfpIpPrefix.Parse("ff02::/16"),
            WfpIpProtocol.IcmpV6,
            remotePort: null),
    ];

    private static WfpIpPrefix[] GetCampusInternalIpv4Prefixes(
        PolicySnapshot snapshot,
        DuskFlowFenceSettings settings)
    {
        var values = settings.CampusIpv4Cidrs
            .Concat(snapshot.Network.CampusInterfaces.SelectMany(static campus =>
                campus.Facts.Snapshot.Routes
                    .Where(static route => !route.IsDefaultRoute)
                    .Select(static route => route.DestinationPrefix)))
            .Concat(snapshot.Network.CampusInterfaces.SelectMany(static campus =>
                campus.Facts.Snapshot.DhcpDnsServers.Select(static address => address + "/32")))
            .ToList();
        var probe = new Uri(settings.CampusProbeUri, UriKind.Absolute);
        if (IPAddress.TryParse(probe.Host, out var probeAddress)
            && probeAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            values.Add($"{probeAddress}/32");
        }

        return ParseIpv4Prefixes(values);
    }

    private static WfpIpPrefix[] ParseIpv4Prefixes(IEnumerable<string> values)
    {
        var prefixes = new HashSet<WfpIpPrefix>();
        foreach (var value in values)
        {
            try
            {
                var parsed = WfpIpPrefix.Parse(
                    DirectRelay.RelayIpv4Prefix.Parse(value).ToString());
                if (parsed.AddressFamily == WfpAddressFamily.IPv4)
                {
                    prefixes.Add(parsed);
                }
            }
            catch (Exception exception) when (
                exception is ArgumentException or FormatException)
            {
                // Inventory may contain IPv6 or transient malformed routes;
                // neither can become an IPv4 campus allow exception.
            }
        }

        return prefixes
            .OrderByDescending(static prefix => prefix.PrefixLength)
            .ThenBy(static prefix => prefix.NetworkAddress.ToString(), StringComparer.Ordinal)
            .ToArray();
    }

    private static WfpEndpointConstraint[] GetDohEndpoints(
        DuskFlowFenceSettings settings)
    {
        return KnownDohEndpointCatalog.Addresses
            .Concat(settings.ExternalDoh?.BootstrapAddresses ?? [])
            .Concat(settings.AdditionalDohAddresses)
            .Select(IPAddress.Parse)
            .Distinct()
            .SelectMany(static address => new[]
            {
                new WfpEndpointConstraint(
                    WfpIpPrefix.Exact(address),
                    WfpIpProtocol.Tcp,
                    443),
                new WfpEndpointConstraint(
                    WfpIpPrefix.Exact(address),
                    WfpIpProtocol.Udp,
                    443),
            })
            .ToArray();
    }

}
