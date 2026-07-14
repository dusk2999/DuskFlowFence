using System.Collections.Immutable;
using DuskFlowFence.Domain;
using DuskFlowFence.Network.Abstractions;

namespace DuskFlowFence.Service.Observation;

public sealed class NetworkFactMapper
{
    private readonly INetworkMemoryLookup _memoryLookup;
    private readonly NetworkFingerprintFactory _fingerprintFactory;

    public NetworkFactMapper(
        INetworkMemoryLookup memoryLookup,
        NetworkFingerprintFactory fingerprintFactory)
    {
        _memoryLookup = memoryLookup
            ?? throw new ArgumentNullException(nameof(memoryLookup));
        _fingerprintFactory = fingerprintFactory
            ?? throw new ArgumentNullException(nameof(fingerprintFactory));
    }

    public NetworkFactsSnapshot Map(
        NetworkInventorySnapshot inventory,
        IReadOnlyDictionary<string, InterfaceHealthFacts> health)
    {
        ArgumentNullException.ThrowIfNull(inventory);
        ArgumentNullException.ThrowIfNull(health);
        var facts = inventory.Interfaces
            .Select(snapshot => TryMap(snapshot, health))
            .Where(static item => item is not null)
            .Select(static item => item!)
            .ToImmutableArray();
        return new NetworkFactsSnapshot(facts);
    }

    private InterfaceFacts? TryMap(
        NetworkInterfaceSnapshot source,
        IReadOnlyDictionary<string, InterfaceHealthFacts> health)
    {
        if (source.InterfaceGuid is not { } interfaceGuid
            || source.InterfaceLuid is not { } interfaceLuid)
        {
            return null;
        }

        var mediaType = MapMediaType(source);
        var expectedTun = IsExpectedV2rayNTun(source);
        var vpn = IsOtherVpn(source, expectedTun);
        var memory = _memoryLookup.Match(source);
        var defaultRoutes = source.Routes
            .Where(static route => route.PrefixLength == 0)
            .ToArray();
        var routeMetric = defaultRoutes.Length == 0
            ? uint.MaxValue
            : defaultRoutes.Min(static route => route.Metric);
        var snapshot = new InterfaceSnapshot(
            new NetworkInterfaceId(
                interfaceGuid,
                interfaceLuid,
                ToIndex(source.Ipv4Index),
                ToIndex(source.Ipv6Index)),
            source.FriendlyName,
            source.Description,
            mediaType,
            MapOperationalStatus(source.LinkState),
            source.Ssid,
            source.UnicastAddresses
                .Where(static item => item.Address.AddressFamily
                    == System.Net.Sockets.AddressFamily.InterNetwork)
                .Select(static item => item.Address.ToString())
                .ToImmutableArray(),
            source.UnicastAddresses
                .Where(static item => item.Address.AddressFamily
                    == System.Net.Sockets.AddressFamily.InterNetworkV6)
                .Select(static item => item.Address.ToString())
                .ToImmutableArray(),
            source.GatewayAddresses
                .Select(static address => address.ToString())
                .ToImmutableArray(),
            source.Routes
                .Select(static route => new RouteFact(
                    string.Concat(route.Destination, "/", route.PrefixLength),
                    route.Metric,
                    route.PrefixLength == 0))
                .ToImmutableArray(),
            source.DnsServerAddresses
                .Select(static address => address.ToString())
                .ToImmutableArray(),
            string.IsNullOrWhiteSpace(source.DnsSuffix)
                ? []
                : [source.DnsSuffix],
            defaultRoutes.Length > 0,
            routeMetric,
            MapProfile(source.ProfileCategory),
            mediaType == NetworkMediaType.Tun,
            expectedTun,
            vpn,
            memory.Role,
            memory.MatchesCampusFingerprint,
            memory.MatchesMobileFingerprint,
            _fingerprintFactory.Create(source, mediaType),
            source.ObservedAt);

        var interfaceHealth = health.TryGetValue(source.StableId, out var measured)
            ? measured
            : new InterfaceHealthFacts(
                HealthStatus.Unknown,
                HealthStatus.Unknown,
                HealthStatus.Unknown,
                source.ObservedAt);
        return new InterfaceFacts(snapshot, interfaceHealth);
    }

    private static uint ToIndex(int? index)
    {
        return index is > 0 ? checked((uint)index.Value) : 0;
    }

    private static NetworkMediaType MapMediaType(NetworkInterfaceSnapshot source)
    {
        if (IsExpectedV2rayNTun(source))
        {
            return NetworkMediaType.Tun;
        }

        if (source.IsLikelyUsbTether)
        {
            return NetworkMediaType.UsbTethering;
        }

        if (ContainsIdentity(source, "hyper-v")
            || source.FriendlyName.StartsWith("vEthernet", StringComparison.OrdinalIgnoreCase))
        {
            return NetworkMediaType.HyperVInternal;
        }

        return source.MediaKind switch
        {
            NetworkMediaKind.WiredEthernet => NetworkMediaType.Ethernet,
            NetworkMediaKind.WirelessLan => NetworkMediaType.WiFi,
            NetworkMediaKind.Loopback => NetworkMediaType.Loopback,
            NetworkMediaKind.Tunnel => NetworkMediaType.Tun,
            NetworkMediaKind.Virtual when IsOtherVpn(source, expectedTun: false) =>
                NetworkMediaType.VirtualPrivateNetwork,
            NetworkMediaKind.Virtual => NetworkMediaType.OtherVirtual,
            NetworkMediaKind.Unknown => NetworkMediaType.Unknown,
            _ => NetworkMediaType.Unknown,
        };
    }

    private static bool IsExpectedV2rayNTun(NetworkInterfaceSnapshot source)
    {
        return ContainsIdentity(source, "singbox_tun")
            || ContainsIdentity(source, "sing-box tun")
            || ContainsIdentity(source, "xray_tun");
    }

    private static bool IsOtherVpn(
        NetworkInterfaceSnapshot source,
        bool expectedTun)
    {
        return !expectedTun
            && (ContainsIdentity(source, "vpn")
                || ContainsIdentity(source, "wireguard")
                || ContainsIdentity(source, "wintun")
                || ContainsIdentity(source, "tap-windows")
                || ContainsIdentity(source, "utun"));
    }

    private static bool ContainsIdentity(
        NetworkInterfaceSnapshot source,
        string value)
    {
        return source.FriendlyName.Contains(value, StringComparison.OrdinalIgnoreCase)
            || source.Description.Contains(value, StringComparison.OrdinalIgnoreCase);
    }

    private static InterfaceOperationalStatus MapOperationalStatus(
        NetworkLinkState state)
    {
        return state switch
        {
            NetworkLinkState.Up => InterfaceOperationalStatus.Up,
            NetworkLinkState.Dormant => InterfaceOperationalStatus.Dormant,
            NetworkLinkState.Down or NetworkLinkState.LowerLayerDown =>
                InterfaceOperationalStatus.Down,
            _ => InterfaceOperationalStatus.Unknown,
        };
    }

    private static NetworkProfileKind MapProfile(NetworkProfileCategory category)
    {
        return category switch
        {
            NetworkProfileCategory.Public => NetworkProfileKind.Public,
            NetworkProfileCategory.Private => NetworkProfileKind.Private,
            NetworkProfileCategory.DomainAuthenticated =>
                NetworkProfileKind.DomainAuthenticated,
            _ => NetworkProfileKind.Unknown,
        };
    }
}
