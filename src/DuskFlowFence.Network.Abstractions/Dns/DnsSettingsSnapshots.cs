using System.Collections.Immutable;
using System.Net;
using System.Text.Json.Serialization;

namespace DuskFlowFence.Network.Abstractions.Dns;

public enum DnsAddressFamily
{
    Ipv4 = 4,
    Ipv6 = 6,
}

public enum DnsInterfaceSettingsApiVersion
{
    Version3 = 3,
    Version4 = 4,
}

public enum DnsServerPropertyKind
{
    DnsOverHttps = 1,
    DnsOverTls = 2,
}

public sealed record DnsOverHttpsSettingsSnapshot(
    string? Template,
    ulong Flags)
{
    public override string ToString()
    {
        return $"DoH(Template=[redacted], Flags=0x{Flags:X})";
    }
}

public sealed record DnsOverTlsSettingsSnapshot(
    string? Hostname,
    ulong Flags,
    ushort Port)
{
    public override string ToString()
    {
        return $"DoT(Hostname=[redacted], Flags=0x{Flags:X}, Port={Port})";
    }
}

public sealed record DnsServerPropertySnapshot
{
    public required uint Version { get; init; }

    public required uint ServerIndex { get; init; }

    public required DnsServerPropertyKind Kind { get; init; }

    public DnsOverHttpsSettingsSnapshot? DnsOverHttps { get; init; }

    public DnsOverTlsSettingsSnapshot? DnsOverTls { get; init; }
}

/// <summary>
/// A persistable, lossless snapshot of the fields returned by
/// GetInterfaceDnsSettings for one address family.
/// </summary>
public sealed record DnsInterfaceFamilySettingsSnapshot
{
    public required DnsAddressFamily AddressFamily { get; init; }

    public required DnsInterfaceSettingsApiVersion ApiVersion { get; init; }

    public required ulong ReturnedFlags { get; init; }

    public string? Domain { get; init; }

    public string? NameServer { get; init; }

    public string? SearchList { get; init; }

    public required uint RegistrationEnabled { get; init; }

    public required uint RegisterAdapterName { get; init; }

    public required uint EnableLlmnr { get; init; }

    public required uint QueryAdapterName { get; init; }

    public string? ProfileNameServer { get; init; }

    public required uint DisableUnconstrainedQueries { get; init; }

    public string? SupplementalSearchList { get; init; }

    public ImmutableArray<DnsServerPropertySnapshot> ServerProperties { get; init; } = [];

    public ImmutableArray<DnsServerPropertySnapshot> ProfileServerProperties { get; init; } = [];

    public uint? EncryptedDnsAdapterFlags { get; init; }

    [JsonIgnore]
    public bool UsesAutomaticNameServers =>
        string.IsNullOrWhiteSpace(NameServer)
        && string.IsNullOrWhiteSpace(ProfileNameServer);
}

public sealed record DnsInterfaceSettingsSnapshot
{
    public required Guid InterfaceGuid { get; init; }

    public required DnsInterfaceFamilySettingsSnapshot Ipv4 { get; init; }

    public required DnsInterfaceFamilySettingsSnapshot Ipv6 { get; init; }

    public required DateTimeOffset CapturedAt { get; init; }

    public DnsInterfaceFamilySettingsSnapshot GetFamily(DnsAddressFamily family)
    {
        return family switch
        {
            DnsAddressFamily.Ipv4 => Ipv4,
            DnsAddressFamily.Ipv6 => Ipv6,
            _ => throw new ArgumentOutOfRangeException(nameof(family)),
        };
    }
}

public static class DnsLoopbackSettings
{
    public static DnsInterfaceFamilySettingsSnapshot CreateIntendedApplied(
        DnsInterfaceFamilySettingsSnapshot baseline)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        var loopback = baseline.AddressFamily switch
        {
            DnsAddressFamily.Ipv4 => IPAddress.Loopback.ToString(),
            DnsAddressFamily.Ipv6 => IPAddress.IPv6Loopback.ToString(),
            _ => throw new ArgumentOutOfRangeException(nameof(baseline)),
        };

        return baseline with
        {
            NameServer = loopback,
            ProfileNameServer = loopback,
            ServerProperties = [],
            ProfileServerProperties = [],
        };
    }

    public static bool IsApplied(DnsInterfaceFamilySettingsSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        return DnsManagedFamilySettingsComparer.Instance.Equals(
            snapshot,
            CreateIntendedApplied(snapshot));
    }
}

/// <summary>
/// Compares only fields owned by a DuskFlowFence DNS transaction. Suffix,
/// registration, LLMNR and other unmodified fields intentionally do not
/// participate in three-way recovery.
/// </summary>
public sealed class DnsManagedFamilySettingsComparer :
    IEqualityComparer<DnsInterfaceFamilySettingsSnapshot>
{
    public static DnsManagedFamilySettingsComparer Instance { get; } = new();

    private DnsManagedFamilySettingsComparer()
    {
    }

    public bool Equals(
        DnsInterfaceFamilySettingsSnapshot? left,
        DnsInterfaceFamilySettingsSnapshot? right)
    {
        if (ReferenceEquals(left, right))
        {
            return true;
        }

        if (left is null || right is null || left.AddressFamily != right.AddressFamily)
        {
            return false;
        }

        return ServerListEquals(left.NameServer, right.NameServer)
            && ServerListEquals(left.ProfileNameServer, right.ProfileNameServer)
            && PropertiesEqual(left.ServerProperties, right.ServerProperties)
            && PropertiesEqual(
                left.ProfileServerProperties,
                right.ProfileServerProperties);
    }

    public int GetHashCode(DnsInterfaceFamilySettingsSnapshot value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var hash = new HashCode();
        hash.Add(value.AddressFamily);
        AddServerListHash(ref hash, value.NameServer);
        AddServerListHash(ref hash, value.ProfileNameServer);
        AddPropertiesHash(ref hash, value.ServerProperties);
        AddPropertiesHash(ref hash, value.ProfileServerProperties);
        return hash.ToHashCode();
    }

    private static bool ServerListEquals(string? left, string? right)
    {
        var leftItems = ParseServerList(left);
        var rightItems = ParseServerList(right);
        return leftItems.SequenceEqual(rightItems, StringComparer.OrdinalIgnoreCase);
    }

    private static ImmutableArray<string> ParseServerList(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return [];
        }

        return value.Split(
                [',', ' ', '\t', '\r', '\n'],
                StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(static item => IPAddress.TryParse(item, out var address)
                ? address.ToString()
                : item)
            .ToImmutableArray();
    }

    private static bool PropertiesEqual(
        ImmutableArray<DnsServerPropertySnapshot> left,
        ImmutableArray<DnsServerPropertySnapshot> right)
    {
        if (left.IsDefault)
        {
            left = [];
        }

        if (right.IsDefault)
        {
            right = [];
        }

        if (left.Length != right.Length)
        {
            return false;
        }

        var leftOrdered = left.OrderBy(static item => item.ServerIndex)
            .ThenBy(static item => item.Kind)
            .ToArray();
        var rightOrdered = right.OrderBy(static item => item.ServerIndex)
            .ThenBy(static item => item.Kind)
            .ToArray();
        for (var index = 0; index < leftOrdered.Length; index++)
        {
            if (!PropertyEquals(leftOrdered[index], rightOrdered[index]))
            {
                return false;
            }
        }

        return true;
    }

    private static bool PropertyEquals(
        DnsServerPropertySnapshot left,
        DnsServerPropertySnapshot right)
    {
        if (left.Version != right.Version
            || left.ServerIndex != right.ServerIndex
            || left.Kind != right.Kind)
        {
            return false;
        }

        return left.Kind switch
        {
            DnsServerPropertyKind.DnsOverHttps =>
                left.DnsOverHttps is { } leftDoh
                && right.DnsOverHttps is { } rightDoh
                && leftDoh.Flags == rightDoh.Flags
                && string.Equals(
                    leftDoh.Template,
                    rightDoh.Template,
                    StringComparison.Ordinal),
            DnsServerPropertyKind.DnsOverTls =>
                left.DnsOverTls is { } leftDot
                && right.DnsOverTls is { } rightDot
                && leftDot.Flags == rightDot.Flags
                && leftDot.Port == rightDot.Port
                && string.Equals(
                    leftDot.Hostname,
                    rightDot.Hostname,
                    StringComparison.OrdinalIgnoreCase),
            _ => false,
        };
    }

    private static void AddServerListHash(ref HashCode hash, string? value)
    {
        foreach (var item in ParseServerList(value))
        {
            hash.Add(item, StringComparer.OrdinalIgnoreCase);
        }
    }

    private static void AddPropertiesHash(
        ref HashCode hash,
        ImmutableArray<DnsServerPropertySnapshot> properties)
    {
        if (properties.IsDefault)
        {
            return;
        }

        foreach (var property in properties
            .OrderBy(static item => item.ServerIndex)
            .ThenBy(static item => item.Kind))
        {
            hash.Add(property.Version);
            hash.Add(property.ServerIndex);
            hash.Add(property.Kind);
            if (property.DnsOverHttps is { } doh)
            {
                hash.Add(doh.Template, StringComparer.Ordinal);
                hash.Add(doh.Flags);
            }

            if (property.DnsOverTls is { } dot)
            {
                hash.Add(dot.Hostname, StringComparer.OrdinalIgnoreCase);
                hash.Add(dot.Flags);
                hash.Add(dot.Port);
            }
        }
    }
}
