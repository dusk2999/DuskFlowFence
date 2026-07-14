using System.Collections.Immutable;
using System.Net;

namespace DuskFlowFence.LeakTesting;

public enum CapturedTransportProtocol : byte
{
    Unknown = 0,
    Icmp = 1,
    Tcp = 6,
    Udp = 17,
    IcmpV6 = 58,
}

public sealed record CapturedPacket(
    long PacketNumber,
    IPAddress SourceAddress,
    IPAddress DestinationAddress,
    CapturedTransportProtocol Protocol,
    ushort? SourcePort,
    ushort? DestinationPort,
    int CapturedLength);

public enum LeakViolationKind
{
    ForbiddenDestination,
    ExternalDns,
    PublicIpv6,
    MissingExpectedCampusDestination,
    MissingExpectedMobileDestination,
}

public sealed record LeakViolation(
    LeakViolationKind Kind,
    long? PacketNumber,
    string ReasonCode,
    string? SourceAddress,
    string? DestinationAddress,
    ushort? DestinationPort);

public sealed record LeakEvidencePolicy
{
    public required ImmutableHashSet<IPAddress> CampusSourceAddresses { get; init; }

    public ImmutableHashSet<IPAddress> MobileSourceAddresses { get; init; } =
        ImmutableHashSet<IPAddress>.Empty;

    public ImmutableHashSet<IPAddress> ForbiddenDestinations { get; init; } =
        ImmutableHashSet<IPAddress>.Empty;

    public ImmutableHashSet<IPAddress> AllowedCampusDnsServers { get; init; } =
        ImmutableHashSet<IPAddress>.Empty;

    public ImmutableHashSet<IPAddress> ExpectedCampusDestinations { get; init; } =
        ImmutableHashSet<IPAddress>.Empty;

    /// <summary>
    /// Explicit public proxy/DNS destinations that the operator authorized to
    /// use the campus egress for the current temporary-outage interval.  This
    /// is deliberately separate from ordinary expected campus traffic: only
    /// these exact destinations may bypass the public-IPv6/forbidden checks.
    /// </summary>
    public ImmutableHashSet<IPAddress> AuthorizedCampusProxyDestinations { get; init; } =
        ImmutableHashSet<IPAddress>.Empty;

    public ImmutableHashSet<IPAddress> ExpectedMobileDestinations { get; init; } =
        ImmutableHashSet<IPAddress>.Empty;

    public ImmutableArray<IpNetworkPrefix> CampusInternalPrefixes { get; init; } = [];
}

public sealed record LeakEvidenceReport(
    string ScenarioLabel,
    DateTimeOffset AnalyzedAt,
    long ParsedPacketCount,
    long CampusOutboundPacketCount,
    long MobileOutboundPacketCount,
    int ViolationCount,
    ImmutableArray<LeakViolation> Violations,
    ImmutableArray<string> ObservedExpectedCampusDestinations,
    ImmutableArray<string> ObservedExpectedMobileDestinations)
{
    public bool Passed => ParsedPacketCount > 0 && ViolationCount == 0;
}

public readonly record struct IpNetworkPrefix
{
    private readonly byte[] _networkBytes;

    public IpNetworkPrefix(IPAddress address, int prefixLength)
    {
        ArgumentNullException.ThrowIfNull(address);
        var bytes = address.GetAddressBytes();
        var maximum = checked(bytes.Length * 8);
        if (prefixLength < 0 || prefixLength > maximum)
        {
            throw new ArgumentOutOfRangeException(nameof(prefixLength));
        }

        PrefixLength = prefixLength;
        _networkBytes = bytes;
        ApplyMask(_networkBytes, prefixLength);
    }

    public int PrefixLength { get; }

    public bool Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var candidate = address.GetAddressBytes();
        if (_networkBytes is null || candidate.Length != _networkBytes.Length)
        {
            return false;
        }

        ApplyMask(candidate, PrefixLength);
        return candidate.AsSpan().SequenceEqual(_networkBytes);
    }

    public static IpNetworkPrefix Parse(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        var slash = value.LastIndexOf('/');
        if (slash <= 0
            || !IPAddress.TryParse(value[..slash], out var address)
            || !int.TryParse(
                value[(slash + 1)..],
                System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture,
                out var prefixLength))
        {
            throw new FormatException("The network prefix is invalid.");
        }

        return new IpNetworkPrefix(address, prefixLength);
    }

    private static void ApplyMask(Span<byte> bytes, int prefixLength)
    {
        var wholeBytes = prefixLength / 8;
        var remainingBits = prefixLength % 8;
        if (remainingBits != 0)
        {
            bytes[wholeBytes] &= (byte)(0xFF << (8 - remainingBits));
            wholeBytes++;
        }

        bytes[wholeBytes..].Clear();
    }
}
