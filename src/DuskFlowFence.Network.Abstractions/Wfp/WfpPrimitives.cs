using System.Net;
using System.Net.Sockets;

namespace DuskFlowFence.Network.Abstractions.Wfp;

public enum WfpAddressFamily
{
    IPv4 = 4,
    IPv6 = 6,
}

public enum WfpIpProtocol : byte
{
    Tcp = 6,
    Udp = 17,
    IcmpV6 = 58,
}

public enum WfpFilterAction
{
    Block = 0,
    Permit = 1,
}

public enum WfpGuardGroup
{
    CoreCampusGuard = 0,
    RelayGuard = 1,
    DnsBrokerGuard = 2,
    GlobalCampusIpv6Guard = 3,
    GlobalCampusDnsGuard = 4,
    ServiceProbeGuard = 5,
}

public enum WfpPolicyMode
{
    Arming = 0,
    Protected = 1,
    CampusPublicDegraded = 2,
    MobileLostBlocked = 3,
    CampusOverride = 4,
    NodeFaultBlocked = 5,
    ConflictBlocked = 6,
}

public enum WfpCampusAuthorization
{
    Denied = 0,
    CurrentOutageAuthorized = 1,
}

public readonly record struct WfpInterfaceLuid
{
    public WfpInterfaceLuid(ulong value)
    {
        if (value == 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(value),
                "A Windows interface LUID must be non-zero.");
        }

        Value = value;
    }

    public ulong Value { get; }

    public override string ToString() => $"0x{Value:X16}";
}

public sealed class WfpApplicationPath : IEquatable<WfpApplicationPath>
{
    public WfpApplicationPath(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        if (!Path.IsPathFullyQualified(path))
        {
            throw new ArgumentException(
                "A WFP application path must be fully qualified.",
                nameof(path));
        }

        var normalizedPath = Path.GetFullPath(path);
        if (!string.Equals(
                Path.GetExtension(normalizedPath),
                ".exe",
                StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "A WFP application path must identify a Windows executable.",
                nameof(path));
        }

        Value = normalizedPath;
    }

    public string Value { get; }

    public bool Equals(WfpApplicationPath? other) =>
        other is not null &&
        StringComparer.OrdinalIgnoreCase.Equals(Value, other.Value);

    public override bool Equals(object? obj) => Equals(obj as WfpApplicationPath);

    public override int GetHashCode() =>
        StringComparer.OrdinalIgnoreCase.GetHashCode(Value);

    public override string ToString() => Value;
}

public sealed class WfpIpPrefix : IEquatable<WfpIpPrefix>
{
    public WfpIpPrefix(IPAddress networkAddress, byte prefixLength)
    {
        ArgumentNullException.ThrowIfNull(networkAddress);

        if (networkAddress.IsIPv4MappedToIPv6)
        {
            throw new ArgumentException(
                "IPv4-mapped IPv6 prefixes are ambiguous and are not accepted.",
                nameof(networkAddress));
        }

        var maximumPrefixLength = networkAddress.AddressFamily switch
        {
            System.Net.Sockets.AddressFamily.InterNetwork => 32,
            System.Net.Sockets.AddressFamily.InterNetworkV6 => 128,
            _ => throw new ArgumentException(
                "Only IPv4 and IPv6 prefixes are supported.",
                nameof(networkAddress)),
        };

        if (prefixLength > maximumPrefixLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(prefixLength),
                $"The prefix length cannot exceed {maximumPrefixLength} bits.");
        }

        var bytes = networkAddress.GetAddressBytes();
        if (!IsCanonicalNetwork(bytes, prefixLength))
        {
            throw new ArgumentException(
                "Host bits in a WFP network prefix must be zero.",
                nameof(networkAddress));
        }

        NetworkAddress = new IPAddress(bytes);
        PrefixLength = prefixLength;
    }

    public IPAddress NetworkAddress { get; }

    public byte PrefixLength { get; }

    public WfpAddressFamily AddressFamily => NetworkAddress.AddressFamily switch
    {
        System.Net.Sockets.AddressFamily.InterNetwork => WfpAddressFamily.IPv4,
        System.Net.Sockets.AddressFamily.InterNetworkV6 => WfpAddressFamily.IPv6,
        _ => throw new InvalidOperationException("The prefix address family is invalid."),
    };

    public bool IsExactAddress => PrefixLength == (AddressFamily == WfpAddressFamily.IPv4 ? 32 : 128);

    public static WfpIpPrefix Exact(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return new WfpIpPrefix(
            address,
            address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                ? (byte)32
                : (byte)128);
    }

    public static WfpIpPrefix Parse(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);

        var separatorIndex = value.LastIndexOf('/');
        if (separatorIndex <= 0 || separatorIndex == value.Length - 1)
        {
            throw new FormatException("A prefix must use address/prefix-length notation.");
        }

        if (!IPAddress.TryParse(value[..separatorIndex], out var address) ||
            !byte.TryParse(value[(separatorIndex + 1)..], out var prefixLength))
        {
            throw new FormatException("The supplied IP prefix is invalid.");
        }

        return new WfpIpPrefix(address, prefixLength);
    }

    public bool Equals(WfpIpPrefix? other) =>
        other is not null &&
        PrefixLength == other.PrefixLength &&
        NetworkAddress.Equals(other.NetworkAddress);

    public override bool Equals(object? obj) => Equals(obj as WfpIpPrefix);

    public override int GetHashCode() => HashCode.Combine(NetworkAddress, PrefixLength);

    public override string ToString() => $"{NetworkAddress}/{PrefixLength}";

    private static bool IsCanonicalNetwork(byte[] addressBytes, int prefixLength)
    {
        var wholeBytes = prefixLength / 8;
        var remainingBits = prefixLength % 8;

        if (remainingBits != 0)
        {
            var hostMask = (byte)(0xFF >> remainingBits);
            if ((addressBytes[wholeBytes] & hostMask) != 0)
            {
                return false;
            }

            wholeBytes++;
        }

        for (var index = wholeBytes; index < addressBytes.Length; index++)
        {
            if (addressBytes[index] != 0)
            {
                return false;
            }
        }

        return true;
    }
}

public sealed record WfpEndpointConstraint
{
    public WfpEndpointConstraint(
        WfpIpPrefix remotePrefix,
        WfpIpProtocol protocol,
        ushort? remotePort)
    {
        ArgumentNullException.ThrowIfNull(remotePrefix);

        if (!Enum.IsDefined(protocol))
        {
            throw new ArgumentOutOfRangeException(nameof(protocol));
        }

        if (protocol == WfpIpProtocol.IcmpV6)
        {
            if (remotePrefix.AddressFamily != WfpAddressFamily.IPv6)
            {
                throw new ArgumentException(
                    "ICMPv6 endpoints must use an IPv6 prefix.",
                    nameof(remotePrefix));
            }

            if (remotePort is not null)
            {
                throw new ArgumentException(
                    "ICMPv6 endpoint constraints do not use a TCP or UDP port.",
                    nameof(remotePort));
            }
        }
        else if (remotePort is null or 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(remotePort),
                "TCP and UDP endpoint constraints require a non-zero port.");
        }

        RemotePrefix = remotePrefix;
        Protocol = protocol;
        RemotePort = remotePort;
    }

    public WfpIpPrefix RemotePrefix { get; }

    public WfpIpProtocol Protocol { get; }

    public ushort? RemotePort { get; }
}
