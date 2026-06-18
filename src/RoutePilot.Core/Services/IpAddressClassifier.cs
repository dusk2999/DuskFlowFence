using System.Net;
using System.Net.Sockets;

namespace RoutePilot.Core.Services;

public static class IpAddressClassifier
{
    public static bool IsUnsafeRouteTarget(string addressText)
    {
        if (!IPAddress.TryParse(addressText, out var address))
        {
            return true;
        }

        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return true;
        }

        var bytes = address.GetAddressBytes();
        return IsThisNetwork(bytes)
            || IsPrivateOrLoopback(bytes)
            || IsLinkLocal(bytes)
            || IsCarrierGradeNat(bytes)
            || IsBenchmarking(bytes)
            || IsMulticastOrReserved(bytes);
    }

    private static bool IsThisNetwork(byte[] bytes)
        => bytes[0] == 0;

    private static bool IsPrivateOrLoopback(byte[] bytes)
        => bytes[0] == 10
            || bytes[0] == 127
            || bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31
            || bytes[0] == 192 && bytes[1] == 168;

    private static bool IsLinkLocal(byte[] bytes)
        => bytes[0] == 169 && bytes[1] == 254;

    private static bool IsCarrierGradeNat(byte[] bytes)
        => bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127;

    private static bool IsBenchmarking(byte[] bytes)
        => bytes[0] == 198 && bytes[1] >= 18 && bytes[1] <= 19;

    private static bool IsMulticastOrReserved(byte[] bytes)
        => bytes[0] >= 224;
}
