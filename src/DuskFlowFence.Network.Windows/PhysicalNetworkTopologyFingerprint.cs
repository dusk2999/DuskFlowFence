using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using DuskFlowFence.Network.Abstractions;

namespace DuskFlowFence.Network.Windows;

internal static class PhysicalNetworkTopologyFingerprint
{
    public static string Create(NetworkInventorySnapshot inventory)
    {
        ArgumentNullException.ThrowIfNull(inventory);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Add(hash, "duskflowfence-physical-topology-v1");
        foreach (var item in inventory.Interfaces
                     .Where(IsPhysicalEgressCandidate)
                     .OrderBy(static value => value.StableId, StringComparer.Ordinal))
        {
            Add(hash, item.StableId);
            Add(hash, item.InterfaceGuid?.ToString("N"));
            Add(hash, item.InterfaceLuid?.ToString(CultureInfo.InvariantCulture));
            Add(hash, item.MediaKind.ToString());
            Add(hash, item.LinkState.ToString());
            Add(hash, item.Ssid);
            Add(hash, Convert.ToHexString(item.PhysicalAddress.AsSpan()));
            foreach (var address in item.UnicastAddresses
                         .Select(static value => value.Address.ToString())
                         .Order(StringComparer.Ordinal))
            {
                Add(hash, address);
            }

            Add(hash, null);
            foreach (var gateway in item.GatewayAddresses
                         .Select(static value => value.ToString())
                         .Order(StringComparer.Ordinal))
            {
                Add(hash, gateway);
            }

            Add(hash, null);
            foreach (var route in item.Routes
                         .Where(static value => value.PrefixLength == 0)
                         .OrderBy(static value => value.AddressFamily)
                         .ThenBy(static value => value.NextHop.ToString(), StringComparer.Ordinal))
            {
                Add(hash, route.AddressFamily.ToString());
                Add(hash, route.NextHop.ToString());
                Add(hash, route.Metric.ToString(CultureInfo.InvariantCulture));
            }

            Add(hash, null);
        }

        return Convert.ToHexString(hash.GetHashAndReset());
    }

    private static bool IsPhysicalEgressCandidate(NetworkInterfaceSnapshot item) =>
        !item.IsKnownVirtual &&
        item.MediaKind is
            NetworkMediaKind.Unknown or
            NetworkMediaKind.WiredEthernet or
            NetworkMediaKind.WirelessLan or
            NetworkMediaKind.MobileBroadband;

    private static void Add(IncrementalHash hash, string? value)
    {
        if (value is null)
        {
            Span<byte> missing = stackalloc byte[sizeof(int)];
            BinaryPrimitives.WriteInt32LittleEndian(missing, -1);
            hash.AppendData(missing);
            return;
        }

        var bytes = Encoding.UTF8.GetBytes(value);
        Span<byte> length = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(length, bytes.Length);
        hash.AppendData(length);
        hash.AppendData(bytes);
    }
}
