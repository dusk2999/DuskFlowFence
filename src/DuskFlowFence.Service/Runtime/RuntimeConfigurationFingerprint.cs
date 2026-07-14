using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using DuskFlowFence.Domain;

namespace DuskFlowFence.Service.Runtime;

internal static class RuntimeConfigurationFingerprint
{
    public static string Create(
        long settingsRevision,
        V2rayNRuntimeObservation v2rayN,
        NetworkClassification network)
    {
        ArgumentNullException.ThrowIfNull(v2rayN);
        ArgumentNullException.ThrowIfNull(network);

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Add(hash, "duskflowfence-runtime-v1");
        Add(hash, settingsRevision.ToString(CultureInfo.InvariantCulture));
        Add(hash, v2rayN.Status.ToString());
        Add(hash, v2rayN.ExecutablePath);
        Add(hash, v2rayN.FileVersion);
        Add(hash, v2rayN.CoreKind);
        Add(hash, NormalizeCoreIdentityPath(v2rayN.CoreExecutablePath));
        Add(hash, v2rayN.TunEnabled?.ToString(CultureInfo.InvariantCulture));
        Add(hash, network.SelectedCampusInterface?.Id.ToString());
        Add(hash, network.SelectedMobileInterface?.Id.ToString());

        foreach (var item in network.Interfaces
                     .Where(IsConfigurationInterface)
                     .OrderBy(static value => value.Id.InterfaceGuid))
        {
            var snapshot = item.Facts.Snapshot;
            Add(hash, item.Id.InterfaceGuid.ToString("N"));
            Add(hash, item.Id.InterfaceLuid.ToString(CultureInfo.InvariantCulture));
            Add(hash, item.Id.Ipv4IfIndex.ToString(CultureInfo.InvariantCulture));
            Add(hash, item.Id.Ipv6IfIndex.ToString(CultureInfo.InvariantCulture));
            Add(hash, snapshot.FriendlyName);
            Add(hash, snapshot.AdapterDescription);
            Add(hash, snapshot.MediaType.ToString());
            Add(hash, snapshot.OperationalStatus.ToString());
            Add(hash, snapshot.Ssid);
            Add(hash, item.Role.ToString());
            Add(hash, item.CampusEvidence.ToString());
            Add(hash, item.MobileEvidence.ToString());
            Add(hash, item.IsLinkActive.ToString(CultureInfo.InvariantCulture));
            Add(hash, item.IsSafeMobile.ToString(CultureInfo.InvariantCulture));
            Add(hash, snapshot.HasDefaultRoute.ToString(CultureInfo.InvariantCulture));
            Add(hash, snapshot.RouteMetric.ToString(CultureInfo.InvariantCulture));

            AddSet(hash, snapshot.Ipv4Addresses);
            AddSet(hash, snapshot.Ipv6Addresses);
            AddSet(hash, snapshot.Gateways);
            AddSet(hash, snapshot.DhcpDnsServers);
            AddSet(hash, snapshot.DnsSuffixes);
            foreach (var route in snapshot.Routes
                         .OrderBy(static value => value.DestinationPrefix, StringComparer.Ordinal)
                         .ThenBy(static value => value.Metric)
                         .ThenBy(static value => value.IsDefaultRoute))
            {
                Add(hash, route.DestinationPrefix);
                Add(hash, route.Metric.ToString(CultureInfo.InvariantCulture));
                Add(hash, route.IsDefaultRoute.ToString(CultureInfo.InvariantCulture));
            }
        }

        return Convert.ToHexString(hash.GetHashAndReset());
    }

    private static bool IsConfigurationInterface(InterfaceClassification item)
    {
        var snapshot = item.Facts.Snapshot;
        return item.IsLinkActive &&
            !snapshot.IsTunInterface &&
            !snapshot.IsVpnInterface &&
            snapshot.MediaType is
                NetworkMediaType.Unknown or
                NetworkMediaType.Ethernet or
                NetworkMediaType.WiFi or
                NetworkMediaType.UsbTethering;
    }

    internal static string? NormalizeCoreIdentityPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return path;
        }

        try
        {
            var fullPath = Path.GetFullPath(path);
            var name = Path.GetFileNameWithoutExtension(fullPath);
            const string marker = ".duskflowfence-original-";
            var markerIndex = name.LastIndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (markerIndex <= 0)
            {
                return fullPath;
            }

            var transaction = name[(markerIndex + marker.Length)..];
            if (transaction.Length != 32 ||
                transaction.Any(static value => !Uri.IsHexDigit(value)))
            {
                return fullPath;
            }

            return Path.Combine(
                Path.GetDirectoryName(fullPath)!,
                name[..markerIndex] + ".exe");
        }
        catch (Exception exception) when (
            exception is ArgumentException or
                NotSupportedException or
                PathTooLongException)
        {
            return path;
        }
    }

    private static void AddSet(IncrementalHash hash, IEnumerable<string> values)
    {
        foreach (var value in values.Order(StringComparer.Ordinal))
        {
            Add(hash, value);
        }

        Add(hash, null);
    }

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
