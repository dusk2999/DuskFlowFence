using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;

namespace DuskFlowFence.Network.Abstractions;

public sealed record NetworkAddressSnapshot(
    IPAddress Address,
    int PrefixLength,
    bool IsDnsEligible,
    bool IsTransient);

public sealed record NetworkRouteSnapshot(
    IPAddress Destination,
    int PrefixLength,
    IPAddress NextHop,
    AddressFamily AddressFamily,
    uint Metric,
    uint Protocol,
    bool IsAutoConfigured);

public sealed record NetworkInterfaceSnapshot
{
    public required string StableId { get; init; }

    public Guid? InterfaceGuid { get; init; }

    public ulong? InterfaceLuid { get; init; }

    public int? Ipv4Index { get; init; }

    public int? Ipv6Index { get; init; }

    public required string FriendlyName { get; init; }

    public required string Description { get; init; }

    public NetworkMediaKind MediaKind { get; init; }

    public NetworkLinkState LinkState { get; init; }

    public NetworkProfileCategory ProfileCategory { get; init; }

    public NetworkConnectivityLevelHint ConnectivityLevelHint { get; init; }

    public bool IsKnownVirtual { get; init; }

    public bool IsLikelyUsbTether { get; init; }

    public long LinkSpeedBitsPerSecond { get; init; }

    public string? Ssid { get; init; }

    public string? DnsSuffix { get; init; }

    public ImmutableArray<byte> PhysicalAddress { get; init; } = [];

    public ImmutableArray<NetworkAddressSnapshot> UnicastAddresses { get; init; } = [];

    public ImmutableArray<IPAddress> GatewayAddresses { get; init; } = [];

    public ImmutableArray<IPAddress> DnsServerAddresses { get; init; } = [];

    public ImmutableArray<IPAddress> DhcpServerAddresses { get; init; } = [];

    public ImmutableArray<NetworkRouteSnapshot> Routes { get; init; } = [];

    public DateTimeOffset ObservedAt { get; init; }

    public bool HasIpv4DefaultRoute => Routes.Any(
        static route => route.AddressFamily == AddressFamily.InterNetwork
            && route.PrefixLength == 0);

    public bool HasIpv6DefaultRoute => Routes.Any(
        static route => route.AddressFamily == AddressFamily.InterNetworkV6
            && route.PrefixLength == 0);

    public IPAddress? GetPreferredSourceAddress(AddressFamily family)
    {
        return UnicastAddresses
            .Select(static address => address.Address)
            .Where(address => address.AddressFamily == family)
            .OrderBy(static address => IsLinkLocal(address))
            .ThenBy(static address => IsAutomaticPrivateAddress(address))
            .FirstOrDefault();
    }

    private static bool IsLinkLocal(IPAddress address)
    {
        return address.AddressFamily == AddressFamily.InterNetworkV6
            ? address.IsIPv6LinkLocal
            : address.GetAddressBytes() is [169, 254, _, _];
    }

    private static bool IsAutomaticPrivateAddress(IPAddress address)
    {
        return address.AddressFamily == AddressFamily.InterNetwork
            && address.GetAddressBytes() is [169, 254, _, _];
    }
}

public sealed record NetworkInventorySnapshot(
    DateTimeOffset CapturedAt,
    ImmutableArray<NetworkInterfaceSnapshot> Interfaces)
{
    public NetworkInterfaceSnapshot? FindByGuid(Guid interfaceGuid)
    {
        return Interfaces.FirstOrDefault(item => item.InterfaceGuid == interfaceGuid);
    }
}
