using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using DuskFlowFence.Network.Abstractions;

namespace DuskFlowFence.Network.Windows;

[SupportedOSPlatform("windows")]
internal static partial class WindowsIpHelper
{
    private const ushort AfUnspecified = 0;
    private const ushort AfInet = 2;
    private const ushort AfInet6 = 23;

    public static ulong? TryConvertGuidToLuid(Guid interfaceGuid)
    {
        return ConvertInterfaceGuidToLuid(in interfaceGuid, out var luid) == 0
            ? luid
            : null;
    }

    public static IReadOnlyList<WindowsRouteEntry> ReadRoutes()
    {
        var result = GetIpForwardTable2(AfUnspecified, out var table);
        if (result != 0 || table == IntPtr.Zero)
        {
            return [];
        }

        try
        {
            var count = Marshal.ReadInt32(table);
            if (count <= 0)
            {
                return [];
            }

            var rowOffset = Marshal.OffsetOf<ForwardTableWithFirstRow>(
                nameof(ForwardTableWithFirstRow.FirstRow)).ToInt32();
            var rowSize = Marshal.SizeOf<MibIpForwardRow2>();
            var routes = new List<WindowsRouteEntry>(count);

            for (var index = 0; index < count; index++)
            {
                var address = IntPtr.Add(table, rowOffset + (index * rowSize));
                var row = Marshal.PtrToStructure<MibIpForwardRow2>(address);
                var destination = ToIpAddress(row.DestinationPrefix.Prefix);
                var nextHop = ToIpAddress(row.NextHop);
                if (destination is null || nextHop is null)
                {
                    continue;
                }

                routes.Add(new WindowsRouteEntry(
                    row.InterfaceLuid,
                    checked((int)row.InterfaceIndex),
                    destination.AddressFamily,
                    destination,
                    row.DestinationPrefix.PrefixLength,
                    nextHop,
                    row.Metric,
                    row.Protocol,
                    row.AutoconfigureAddress != 0));
            }

            return routes;
        }
        finally
        {
            FreeMibTable(table);
        }
    }

    public static unsafe WindowsBestRouteQueryResult QueryBestRoute(
        ulong? interfaceLuid,
        int? interfaceIndex,
        IPAddress? sourceAddress,
        IPAddress destinationAddress)
    {
        ArgumentNullException.ThrowIfNull(destinationAddress);
        if ((interfaceLuid is null or 0 && interfaceIndex is null or <= 0)
            || destinationAddress.AddressFamily is not (
                AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
            || sourceAddress is not null
            && sourceAddress.AddressFamily != destinationAddress.AddressFamily)
        {
            return new WindowsBestRouteQueryResult(87, null);
        }

        var luid = interfaceLuid.GetValueOrDefault();
        var index = interfaceIndex is > 0
            ? checked((uint)interfaceIndex.Value)
            : 0;
        var destination = FromIpAddress(destinationAddress);
        var source = sourceAddress is null
            ? default
            : FromIpAddress(sourceAddress);
        var result = GetBestRoute2(
            luid == 0 ? null : &luid,
            index,
            sourceAddress is null ? null : &source,
            in destination,
            0,
            out var route,
            out var bestSource);
        if (result != 0)
        {
            return new WindowsBestRouteQueryResult(result, null);
        }

        var bestSourceAddress = ToIpAddress(bestSource);
        var destinationPrefix = ToIpAddress(route.DestinationPrefix.Prefix);
        var nextHop = ToIpAddress(route.NextHop);
        if (bestSourceAddress is null || destinationPrefix is null || nextHop is null)
        {
            return new WindowsBestRouteQueryResult(13, null);
        }

        return new WindowsBestRouteQueryResult(
            0,
            new WindowsBestRouteEntry(
                route.InterfaceLuid,
                checked((int)route.InterfaceIndex),
                bestSourceAddress,
                destinationPrefix,
                route.DestinationPrefix.PrefixLength,
                nextHop,
                route.Metric,
                route.Protocol));
    }

    private static unsafe IPAddress? ToIpAddress(SockaddrInet address)
    {
        var bytes = address.Bytes;
        if (address.Family == AfInet)
        {
            return new IPAddress(new ReadOnlySpan<byte>(bytes + 4, 4));
        }

        if (address.Family == AfInet6)
        {
            var scopeId = BitConverter.ToUInt32(
                new ReadOnlySpan<byte>(bytes + 24, sizeof(uint)));
            return new IPAddress(
                new ReadOnlySpan<byte>(bytes + 8, 16),
                scopeId);
        }

        return null;
    }

    private static unsafe SockaddrInet FromIpAddress(IPAddress address)
    {
        var result = default(SockaddrInet);
        result.Family = address.AddressFamily switch
        {
            AddressFamily.InterNetwork => AfInet,
            AddressFamily.InterNetworkV6 => AfInet6,
            _ => throw new ArgumentException(
                "Only IPv4 and IPv6 addresses are supported.",
                nameof(address)),
        };

        var addressBytes = address.GetAddressBytes();
        var target = result.Bytes;
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            addressBytes.CopyTo(new Span<byte>(target + 4, 4));
        }
        else
        {
            addressBytes.CopyTo(new Span<byte>(target + 8, 16));
            if (address.ScopeId is < 0 or > uint.MaxValue)
            {
                throw new ArgumentException(
                    "The IPv6 scope identifier is out of range.",
                    nameof(address));
            }

            BinaryPrimitives.WriteUInt32LittleEndian(
                new Span<byte>(target + 24, sizeof(uint)),
                checked((uint)address.ScopeId));
        }

        return result;
    }

    [LibraryImport("iphlpapi.dll")]
    private static partial uint ConvertInterfaceGuidToLuid(
        in Guid interfaceGuid,
        out ulong interfaceLuid);

    [LibraryImport("iphlpapi.dll")]
    private static partial uint GetIpForwardTable2(
        ushort addressFamily,
        out IntPtr table);

    [LibraryImport("iphlpapi.dll")]
    private static partial void FreeMibTable(IntPtr memory);

    [LibraryImport("iphlpapi.dll")]
    private static unsafe partial uint GetBestRoute2(
        ulong* interfaceLuid,
        uint interfaceIndex,
        SockaddrInet* sourceAddress,
        in SockaddrInet destinationAddress,
        uint addressSortOptions,
        out MibIpForwardRow2 bestRoute,
        out SockaddrInet bestSourceAddress);

    [StructLayout(LayoutKind.Explicit, Size = 28)]
    private unsafe struct SockaddrInet
    {
        [FieldOffset(0)]
        public ushort Family;

        [FieldOffset(0)]
        private uint _alignment;

        [FieldOffset(0)]
        public fixed byte Bytes[28];
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IpAddressPrefix
    {
        public SockaddrInet Prefix;
        public byte PrefixLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibIpForwardRow2
    {
        public ulong InterfaceLuid;
        public uint InterfaceIndex;
        public IpAddressPrefix DestinationPrefix;
        public SockaddrInet NextHop;
        public byte SitePrefixLength;
        public uint ValidLifetime;
        public uint PreferredLifetime;
        public uint Metric;
        public uint Protocol;
        public byte Loopback;
        public byte AutoconfigureAddress;
        public byte Publish;
        public byte Immortal;
        public uint Age;
        public uint Origin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ForwardTableWithFirstRow
    {
        public uint Count;
        public MibIpForwardRow2 FirstRow;
    }
}

internal sealed record WindowsBestRouteQueryResult(
    uint NativeErrorCode,
    WindowsBestRouteEntry? Route);

internal sealed record WindowsBestRouteEntry(
    ulong InterfaceLuid,
    int InterfaceIndex,
    IPAddress BestSourceAddress,
    IPAddress DestinationPrefix,
    int PrefixLength,
    IPAddress NextHop,
    uint Metric,
    uint Protocol);

[SupportedOSPlatform("windows")]
internal interface IWindowsRouteReader
{
    IReadOnlyList<WindowsRouteEntry> ReadRoutes();
}

[SupportedOSPlatform("windows")]
internal sealed class WindowsRouteReader : IWindowsRouteReader
{
    public IReadOnlyList<WindowsRouteEntry> ReadRoutes()
    {
        return WindowsIpHelper.ReadRoutes();
    }
}

internal sealed record WindowsRouteEntry(
    ulong InterfaceLuid,
    int InterfaceIndex,
    AddressFamily AddressFamily,
    IPAddress Destination,
    int PrefixLength,
    IPAddress NextHop,
    uint Metric,
    uint Protocol,
    bool IsAutoConfigured)
{
    public NetworkRouteSnapshot ToSnapshot()
    {
        return new NetworkRouteSnapshot(
            Destination,
            PrefixLength,
            NextHop,
            AddressFamily,
            Metric,
            Protocol,
            IsAutoConfigured);
    }
}
