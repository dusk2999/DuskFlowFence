using System.Collections.Immutable;

namespace DuskFlowFence.Domain;

public readonly record struct NetworkInterfaceId(
    Guid InterfaceGuid,
    ulong InterfaceLuid,
    uint Ipv4IfIndex,
    uint Ipv6IfIndex);

public enum NetworkMediaType
{
    Unknown,
    Ethernet,
    WiFi,
    UsbTethering,
    Loopback,
    Tun,
    VirtualPrivateNetwork,
    HyperVInternal,
    OtherVirtual,
}

public enum InterfaceOperationalStatus
{
    Unknown,
    Down,
    Dormant,
    Up,
}

public enum NetworkProfileKind
{
    Unknown,
    Public,
    Private,
    DomainAuthenticated,
}

public enum RememberedInterfaceRole
{
    None,
    Campus,
    Mobile,
    Ignore,
}

public enum HealthStatus
{
    Unknown,
    Healthy,
    Unhealthy,
}

public sealed record NetworkFingerprint(
    string? PnpInstanceIdHash,
    string? MacAddressHash,
    NetworkMediaType MediaType,
    string? Ssid,
    string? DhcpGatewayPrefix);

public sealed record RouteFact(
    string DestinationPrefix,
    uint Metric,
    bool IsDefaultRoute);

public sealed record InterfaceSnapshot(
    NetworkInterfaceId Id,
    string FriendlyName,
    string AdapterDescription,
    NetworkMediaType MediaType,
    InterfaceOperationalStatus OperationalStatus,
    string? Ssid,
    ImmutableArray<string> Ipv4Addresses,
    ImmutableArray<string> Ipv6Addresses,
    ImmutableArray<string> Gateways,
    ImmutableArray<RouteFact> Routes,
    ImmutableArray<string> DhcpDnsServers,
    ImmutableArray<string> DnsSuffixes,
    bool HasDefaultRoute,
    uint RouteMetric,
    NetworkProfileKind NetworkProfile,
    bool IsTunInterface,
    bool IsExpectedV2rayNTun,
    bool IsVpnInterface,
    RememberedInterfaceRole RememberedRole,
    bool MatchesRememberedCampusFingerprint,
    bool MatchesRememberedMobileFingerprint,
    NetworkFingerprint? Fingerprint,
    DateTimeOffset LastChangedAt);

public sealed record InterfaceHealthFacts(
    HealthStatus LinkHealth,
    HealthStatus CampusProbeHealth,
    HealthStatus PublicHealth,
    DateTimeOffset CheckedAt);

public sealed record InterfaceFacts(
    InterfaceSnapshot Snapshot,
    InterfaceHealthFacts Health);

public sealed record NetworkFactsSnapshot(
    ImmutableArray<InterfaceFacts> Interfaces)
{
    public static NetworkFactsSnapshot Empty { get; } = new(ImmutableArray<InterfaceFacts>.Empty);
}
