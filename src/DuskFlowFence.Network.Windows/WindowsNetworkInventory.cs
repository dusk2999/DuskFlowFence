using System.Collections.Immutable;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.Versioning;
using DuskFlowFence.Network.Abstractions;

namespace DuskFlowFence.Network.Windows;

[SupportedOSPlatform("windows")]
public sealed class WindowsNetworkInventory : INetworkInventory
{
    private readonly IWindowsSsidReader _ssidReader;
    private readonly IWindowsRouteReader _routeReader;
    private readonly IWindowsConnectivityHintReader _connectivityHintReader;

    public WindowsNetworkInventory()
        : this(
            new WindowsSsidReader(),
            new WindowsRouteReader(),
            new WindowsConnectivityHintReader())
    {
    }

    internal WindowsNetworkInventory(
        IWindowsSsidReader ssidReader,
        IWindowsRouteReader routeReader,
        IWindowsConnectivityHintReader connectivityHintReader)
    {
        _ssidReader = ssidReader ?? throw new ArgumentNullException(nameof(ssidReader));
        _routeReader = routeReader ?? throw new ArgumentNullException(nameof(routeReader));
        _connectivityHintReader = connectivityHintReader
            ?? throw new ArgumentNullException(nameof(connectivityHintReader));
    }

    public ValueTask<NetworkInventorySnapshot> CaptureAsync(
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var capturedAt = DateTimeOffset.UtcNow;
        var ssids = _ssidReader.ReadConnectedSsids();
        var routes = _routeReader.ReadRoutes();
        var snapshots = ImmutableArray.CreateBuilder<NetworkInterfaceSnapshot>();
        foreach (var networkInterface in NetworkInterface.GetAllNetworkInterfaces())
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                snapshots.Add(CreateSnapshot(
                    networkInterface,
                    capturedAt,
                    ssids,
                    routes,
                    _connectivityHintReader));
            }
            catch (NetworkInformationException)
            {
                // An adapter can disappear between enumeration and property reads.
            }
        }

        snapshots.Sort(static (left, right) => StringComparer.OrdinalIgnoreCase.Compare(
            left.StableId,
            right.StableId));

        return ValueTask.FromResult(new NetworkInventorySnapshot(
            capturedAt,
            snapshots.ToImmutable()));
    }

    private static NetworkInterfaceSnapshot CreateSnapshot(
        NetworkInterface networkInterface,
        DateTimeOffset capturedAt,
        IReadOnlyDictionary<Guid, string> ssids,
        IReadOnlyList<WindowsRouteEntry> routes,
        IWindowsConnectivityHintReader connectivityHintReader)
    {
        var properties = networkInterface.GetIPProperties();
        var interfaceGuid = Guid.TryParse(networkInterface.Id, out var parsedGuid)
            ? parsedGuid
            : (Guid?)null;
        var ipv4Index = GetIpv4Index(properties);
        var ipv6Index = GetIpv6Index(properties);
        var luid = interfaceGuid is { } guid
            ? WindowsIpHelper.TryConvertGuidToLuid(guid)
            : null;
        var media = GetMediaKind(networkInterface);
        var isVirtual = IsKnownVirtual(networkInterface, media);
        var connectivityIndex = ipv4Index is > 0
            ? ipv4Index
            : ipv6Index is > 0
                ? ipv6Index
                : null;
        var connectivityLevel = connectivityIndex is { } interfaceIndex
            ? connectivityHintReader.Read(checked((uint)interfaceIndex))
            : NetworkConnectivityLevelHint.Unknown;
        var interfaceRoutes = routes
            .Where(route => (luid is not null && route.InterfaceLuid == luid)
                || (route.AddressFamily == AddressFamily.InterNetwork
                    && ipv4Index is not null
                    && route.InterfaceIndex == ipv4Index)
                || (route.AddressFamily == AddressFamily.InterNetworkV6
                    && ipv6Index is not null
                    && route.InterfaceIndex == ipv6Index))
            .Select(static route => route.ToSnapshot())
            .ToImmutableArray();

        return new NetworkInterfaceSnapshot
        {
            StableId = networkInterface.Id,
            InterfaceGuid = interfaceGuid,
            InterfaceLuid = luid,
            Ipv4Index = ipv4Index,
            Ipv6Index = ipv6Index,
            FriendlyName = networkInterface.Name,
            Description = networkInterface.Description,
            MediaKind = media is NetworkMediaKind.Tunnel or NetworkMediaKind.Loopback
                ? media
                : isVirtual
                    ? NetworkMediaKind.Virtual
                    : media,
            LinkState = MapOperationalStatus(networkInterface.OperationalStatus),
            ProfileCategory = NetworkProfileCategory.Unknown,
            ConnectivityLevelHint = connectivityLevel,
            IsKnownVirtual = isVirtual,
            IsLikelyUsbTether = IsLikelyUsbTether(networkInterface),
            LinkSpeedBitsPerSecond = networkInterface.Speed,
            Ssid = interfaceGuid is { } wirelessGuid
                && ssids.TryGetValue(wirelessGuid, out var ssid)
                    ? ssid
                    : null,
            DnsSuffix = EmptyToNull(properties.DnsSuffix),
            PhysicalAddress = [.. networkInterface.GetPhysicalAddress().GetAddressBytes()],
            UnicastAddresses = properties.UnicastAddresses
                .Select(CreateAddressSnapshot)
                .ToImmutableArray(),
            GatewayAddresses = properties.GatewayAddresses
                .Select(static item => item.Address)
                .ToImmutableArray(),
            DnsServerAddresses = properties.DnsAddresses.ToImmutableArray(),
            DhcpServerAddresses = properties.DhcpServerAddresses.ToImmutableArray(),
            Routes = interfaceRoutes,
            ObservedAt = capturedAt,
        };
    }

    private static NetworkAddressSnapshot CreateAddressSnapshot(
        UnicastIPAddressInformation address)
    {
        return new NetworkAddressSnapshot(
            address.Address,
            address.PrefixLength,
            address.IsDnsEligible,
            address.SuffixOrigin == SuffixOrigin.Random);
    }

    private static int? GetIpv4Index(IPInterfaceProperties properties)
    {
        try
        {
            return properties.GetIPv4Properties()?.Index;
        }
        catch (NetworkInformationException)
        {
            return null;
        }
    }

    private static int? GetIpv6Index(IPInterfaceProperties properties)
    {
        try
        {
            return properties.GetIPv6Properties()?.Index;
        }
        catch (NetworkInformationException)
        {
            return null;
        }
    }

    private static NetworkMediaKind GetMediaKind(NetworkInterface networkInterface)
    {
        return networkInterface.NetworkInterfaceType switch
        {
            NetworkInterfaceType.Ethernet
                or NetworkInterfaceType.Ethernet3Megabit
                or NetworkInterfaceType.FastEthernetFx
                or NetworkInterfaceType.FastEthernetT
                or NetworkInterfaceType.GigabitEthernet => NetworkMediaKind.WiredEthernet,
            NetworkInterfaceType.Wireless80211 => NetworkMediaKind.WirelessLan,
            NetworkInterfaceType.GenericModem
                or NetworkInterfaceType.Ppp
                or NetworkInterfaceType.Wman
                or NetworkInterfaceType.Wwanpp
                or NetworkInterfaceType.Wwanpp2 => NetworkMediaKind.MobileBroadband,
            NetworkInterfaceType.Tunnel => NetworkMediaKind.Tunnel,
            NetworkInterfaceType.Loopback => NetworkMediaKind.Loopback,
            NetworkInterfaceType.Unknown => NetworkMediaKind.Unknown,
            _ => NetworkMediaKind.Other,
        };
    }

    private static bool IsKnownVirtual(
        NetworkInterface networkInterface,
        NetworkMediaKind mediaKind)
    {
        return IsKnownVirtualIdentity(
            networkInterface.Name,
            networkInterface.Description,
            mediaKind);
    }

    internal static bool IsKnownVirtualIdentity(
        string name,
        string description,
        NetworkMediaKind mediaKind)
    {
        if (mediaKind is NetworkMediaKind.Tunnel or NetworkMediaKind.Loopback)
        {
            return true;
        }

        var identity = string.Concat(name, " ", description);
        string[] markers =
        [
            "virtual",
            "vmware",
            "hyper-v",
            "vethernet",
            "vpn",
            "wireguard",
            "wintun",
            "tap-windows",
            "tun adapter",
            "singbox",
            "sing-box",
            "xray_tun",
            "packet driver (npcap)",
            "wfp native mac layer lightweight filter",
            "wfp 802.3 mac layer lightweight filter",
            "qos packet scheduler",
            "native wifi filter driver",
            "virtual wifi filter driver",
            "wan miniport",
        ];

        return markers.Any(marker => identity.Contains(
            marker,
            StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsLikelyUsbTether(NetworkInterface networkInterface)
    {
        var identity = string.Concat(
            networkInterface.Name,
            " ",
            networkInterface.Description);
        string[] markers =
        [
            "rndis",
            "remote ndis",
            "iphone",
            "usb ethernet",
            "usb mobile",
            "tether",
        ];

        return markers.Any(marker => identity.Contains(
            marker,
            StringComparison.OrdinalIgnoreCase));
    }

    private static NetworkLinkState MapOperationalStatus(OperationalStatus status)
    {
        return status switch
        {
            OperationalStatus.Up => NetworkLinkState.Up,
            OperationalStatus.Down => NetworkLinkState.Down,
            OperationalStatus.Dormant => NetworkLinkState.Dormant,
            OperationalStatus.LowerLayerDown => NetworkLinkState.LowerLayerDown,
            OperationalStatus.Testing => NetworkLinkState.Testing,
            _ => NetworkLinkState.Unknown,
        };
    }

    private static string? EmptyToNull(string value)
    {
        return string.IsNullOrWhiteSpace(value) ? null : value;
    }
}
