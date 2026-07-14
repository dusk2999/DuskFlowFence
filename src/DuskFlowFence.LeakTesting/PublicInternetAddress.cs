using System.Net;
using System.Net.Sockets;

namespace DuskFlowFence.LeakTesting;

public static class PublicInternetAddress
{
    private static readonly (IPAddress Network, int PrefixLength)[] SpecialUse =
    [
        (IPAddress.Parse("0.0.0.0"), 8),
        (IPAddress.Parse("10.0.0.0"), 8),
        (IPAddress.Parse("100.64.0.0"), 10),
        (IPAddress.Parse("127.0.0.0"), 8),
        (IPAddress.Parse("169.254.0.0"), 16),
        (IPAddress.Parse("172.16.0.0"), 12),
        (IPAddress.Parse("192.0.0.0"), 24),
        (IPAddress.Parse("192.0.2.0"), 24),
        (IPAddress.Parse("192.168.0.0"), 16),
        (IPAddress.Parse("198.18.0.0"), 15),
        (IPAddress.Parse("198.51.100.0"), 24),
        (IPAddress.Parse("203.0.113.0"), 24),
        (IPAddress.Parse("224.0.0.0"), 4),
        (IPAddress.Parse("240.0.0.0"), 4),
        (IPAddress.Parse("::"), 128),
        (IPAddress.Parse("::1"), 128),
        (IPAddress.Parse("100::"), 64),
        (IPAddress.Parse("2001:2::"), 48),
        (IPAddress.Parse("2001:db8::"), 32),
        (IPAddress.Parse("2001:10::"), 28),
        (IPAddress.Parse("2001:20::"), 28),
        (IPAddress.Parse("3fff::"), 20),
        (IPAddress.Parse("fc00::"), 7),
        (IPAddress.Parse("fe80::"), 10),
        (IPAddress.Parse("ff00::"), 8),
    ];

    public static bool IsPublic(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return address.AddressFamily is AddressFamily.InterNetwork
                or AddressFamily.InterNetworkV6
            && !SpecialUse.Any(prefix => Contains(
                prefix.Network,
                prefix.PrefixLength,
                address));
    }

    private static bool Contains(
        IPAddress network,
        int prefixLength,
        IPAddress address)
    {
        if (network.AddressFamily != address.AddressFamily)
        {
            return false;
        }

        var left = network.GetAddressBytes();
        var right = address.GetAddressBytes();
        var fullBytes = prefixLength / 8;
        var remainingBits = prefixLength % 8;
        if (!left.AsSpan(0, fullBytes).SequenceEqual(right.AsSpan(0, fullBytes)))
        {
            return false;
        }

        if (remainingBits == 0)
        {
            return true;
        }

        var mask = unchecked((byte)(0xff << (8 - remainingBits)));
        return (left[fullBytes] & mask) == (right[fullBytes] & mask);
    }
}
