using System.Collections.Immutable;
using System.Runtime.InteropServices;
using DuskFlowFence.Network.Abstractions.Dns;

namespace DuskFlowFence.Network.Windows.Dns.Native;

internal static class DnsNativeConstants
{
    public const uint InterfaceSettingsVersion3 = 3;
    public const uint InterfaceSettingsVersion4 = 4;
    public const uint ServerPropertyVersion1 = 1;

    public const ulong SettingIpv6 = 0x0001;
    public const ulong SettingNameServer = 0x0002;
    public const ulong SettingProfileNameServer = 0x0200;
    public const ulong SettingDoh = 0x1000;
    public const ulong SettingDohProfile = 0x2000;
    public const ulong SettingDot = 0x10000;
    public const ulong SettingDotProfile = 0x20000;

    public const uint ErrorSuccess = 0;
    public const uint ErrorInvalidParameter = 87;
    public const uint ErrorNotSupported = 50;
    public const uint ErrorCallNotImplemented = 120;
}

[StructLayout(LayoutKind.Sequential)]
internal struct NativeDnsDohServerSettings
{
    public nint Template;
    public ulong Flags;
}

[StructLayout(LayoutKind.Sequential)]
internal struct NativeDnsDotServerSettings
{
    public nint Hostname;
    public ulong Flags;
    public ushort Port;
}

[StructLayout(LayoutKind.Sequential)]
internal struct NativeDnsServerProperty
{
    public uint Version;
    public uint ServerIndex;
    public int Type;
    public nint Property;
}

[StructLayout(LayoutKind.Sequential)]
internal struct NativeDnsInterfaceSettings3
{
    public uint Version;
    public ulong Flags;
    public nint Domain;
    public nint NameServer;
    public nint SearchList;
    public uint RegistrationEnabled;
    public uint RegisterAdapterName;
    public uint EnableLlmnr;
    public uint QueryAdapterName;
    public nint ProfileNameServer;
    public uint DisableUnconstrainedQueries;
    public nint SupplementalSearchList;
    public uint ServerPropertyCount;
    public nint ServerProperties;
    public uint ProfileServerPropertyCount;
    public nint ProfileServerProperties;
}

[StructLayout(LayoutKind.Sequential)]
internal struct NativeDnsInterfaceSettings4
{
    public uint Version;
    public ulong Flags;
    public nint Domain;
    public nint NameServer;
    public nint SearchList;
    public uint RegistrationEnabled;
    public uint RegisterAdapterName;
    public uint EnableLlmnr;
    public uint QueryAdapterName;
    public nint ProfileNameServer;
    public uint DisableUnconstrainedQueries;
    public nint SupplementalSearchList;
    public uint ServerPropertyCount;
    public nint ServerProperties;
    public uint ProfileServerPropertyCount;
    public nint ProfileServerProperties;
    public uint EncryptedDnsAdapterFlags;
}

internal static partial class WindowsDnsNative
{
    private const int MaximumNativeStringLength = 8192;
    private const uint MaximumServerProperties = 64;

    static WindowsDnsNative()
    {
        if (IntPtr.Size != 8
            || Marshal.SizeOf<NativeDnsInterfaceSettings3>() != 112
            || Marshal.SizeOf<NativeDnsInterfaceSettings4>() != 120
            || Marshal.SizeOf<NativeDnsServerProperty>() != 24
            || Marshal.SizeOf<NativeDnsDohServerSettings>() != 16
            || Marshal.SizeOf<NativeDnsDotServerSettings>() != 24
            || !HasExpectedOffsets())
        {
            throw new PlatformNotSupportedException(
                "The DNS native structure layout is not valid for Windows x64.");
        }
    }

    public static DnsInterfaceFamilySettingsSnapshot Capture(
        Guid interfaceGuid,
        DnsAddressFamily family)
    {
        // Windows 11 accepts DNS_SETTING_IPV6 as the family selector for Get,
        // although the public GetInterfaceDnsSettings page says Flags should
        // otherwise be empty. EnsureFamilyFlag makes this fail closed if a
        // target build does not preserve that selector.
        var settings4 = new NativeDnsInterfaceSettings4
        {
            Version = DnsNativeConstants.InterfaceSettingsVersion4,
            Flags = family == DnsAddressFamily.Ipv6
                ? DnsNativeConstants.SettingIpv6
                : 0,
        };
        var result = GetInterfaceDnsSettings4(interfaceGuid, ref settings4);
        if (result == DnsNativeConstants.ErrorSuccess)
        {
            try
            {
                return Map(settings4, family);
            }
            finally
            {
                FreeInterfaceDnsSettings4(ref settings4);
            }
        }

        if (result is not (
            DnsNativeConstants.ErrorInvalidParameter
            or DnsNativeConstants.ErrorNotSupported
            or DnsNativeConstants.ErrorCallNotImplemented))
        {
            throw new WindowsDnsSettingsException(
                "GetInterfaceDnsSettings(version 4)",
                interfaceGuid,
                result);
        }

        var settings3 = new NativeDnsInterfaceSettings3
        {
            Version = DnsNativeConstants.InterfaceSettingsVersion3,
            Flags = family == DnsAddressFamily.Ipv6
                ? DnsNativeConstants.SettingIpv6
                : 0,
        };
        result = GetInterfaceDnsSettings3(interfaceGuid, ref settings3);
        if (result != DnsNativeConstants.ErrorSuccess)
        {
            throw new WindowsDnsSettingsException(
                "GetInterfaceDnsSettings(version 3)",
                interfaceGuid,
                result);
        }

        try
        {
            return Map(settings3, family);
        }
        finally
        {
            FreeInterfaceDnsSettings3(ref settings3);
        }
    }

    public static void WriteManaged(
        Guid interfaceGuid,
        DnsInterfaceFamilySettingsSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        using var arena = new DnsNativeSettingsArena();
        var serverProperties = arena.AddProperties(
            snapshot.ServerProperties,
            snapshot.NameServer);
        var profileProperties = arena.AddProperties(
            snapshot.ProfileServerProperties,
            snapshot.ProfileNameServer);
        var flags = DnsNativeConstants.SettingNameServer
            | DnsNativeConstants.SettingProfileNameServer
            | DnsNativeConstants.SettingDoh
            | DnsNativeConstants.SettingDohProfile;
        if (snapshot.AddressFamily == DnsAddressFamily.Ipv6)
        {
            flags |= DnsNativeConstants.SettingIpv6;
        }

        uint result;
        switch (snapshot.ApiVersion)
        {
            case DnsInterfaceSettingsApiVersion.Version4:
                flags |= DnsNativeConstants.SettingDot
                    | DnsNativeConstants.SettingDotProfile;
                var settings4 = new NativeDnsInterfaceSettings4
                {
                    Version = DnsNativeConstants.InterfaceSettingsVersion4,
                    Flags = flags,
                    NameServer = arena.AddRequiredString(snapshot.NameServer),
                    ProfileNameServer = arena.AddRequiredString(
                        snapshot.ProfileNameServer),
                    ServerPropertyCount = serverProperties.Count,
                    ServerProperties = serverProperties.Pointer,
                    ProfileServerPropertyCount = profileProperties.Count,
                    ProfileServerProperties = profileProperties.Pointer,
                };
                result = SetInterfaceDnsSettings4(interfaceGuid, in settings4);
                break;
            case DnsInterfaceSettingsApiVersion.Version3:
                if (ContainsDot(snapshot.ServerProperties)
                    || ContainsDot(snapshot.ProfileServerProperties))
                {
                    throw new InvalidDataException(
                        "DNS-over-TLS properties cannot be restored with API version 3.");
                }

                var settings3 = new NativeDnsInterfaceSettings3
                {
                    Version = DnsNativeConstants.InterfaceSettingsVersion3,
                    Flags = flags,
                    NameServer = arena.AddRequiredString(snapshot.NameServer),
                    ProfileNameServer = arena.AddRequiredString(
                        snapshot.ProfileNameServer),
                    ServerPropertyCount = serverProperties.Count,
                    ServerProperties = serverProperties.Pointer,
                    ProfileServerPropertyCount = profileProperties.Count,
                    ProfileServerProperties = profileProperties.Pointer,
                };
                result = SetInterfaceDnsSettings3(interfaceGuid, in settings3);
                break;
            default:
                throw new InvalidDataException(
                    "The DNS interface settings API version is unsupported.");
        }

        if (result != DnsNativeConstants.ErrorSuccess)
        {
            throw new WindowsDnsSettingsException(
                "SetInterfaceDnsSettings",
                interfaceGuid,
                result);
        }
    }

    internal static bool HasExpectedX64Layout()
    {
        return IntPtr.Size == 8
            && Marshal.SizeOf<NativeDnsInterfaceSettings3>() == 112
            && Marshal.SizeOf<NativeDnsInterfaceSettings4>() == 120
            && Marshal.SizeOf<NativeDnsServerProperty>() == 24
            && Marshal.SizeOf<NativeDnsDohServerSettings>() == 16
            && Marshal.SizeOf<NativeDnsDotServerSettings>() == 24
            && HasExpectedOffsets();
    }

    private static bool HasExpectedOffsets()
    {
        return Marshal.OffsetOf<NativeDnsInterfaceSettings4>(
                nameof(NativeDnsInterfaceSettings4.Flags)).ToInt64() == 8
            && Marshal.OffsetOf<NativeDnsInterfaceSettings4>(
                nameof(NativeDnsInterfaceSettings4.NameServer)).ToInt64() == 24
            && Marshal.OffsetOf<NativeDnsInterfaceSettings4>(
                nameof(NativeDnsInterfaceSettings4.ProfileNameServer)).ToInt64() == 56
            && Marshal.OffsetOf<NativeDnsInterfaceSettings4>(
                nameof(NativeDnsInterfaceSettings4.ServerProperties)).ToInt64() == 88
            && Marshal.OffsetOf<NativeDnsInterfaceSettings4>(
                nameof(NativeDnsInterfaceSettings4.ProfileServerProperties)).ToInt64() == 104
            && Marshal.OffsetOf<NativeDnsInterfaceSettings4>(
                nameof(NativeDnsInterfaceSettings4.EncryptedDnsAdapterFlags)).ToInt64() == 112
            && Marshal.OffsetOf<NativeDnsServerProperty>(
                nameof(NativeDnsServerProperty.Property)).ToInt64() == 16;
    }

    private static DnsInterfaceFamilySettingsSnapshot Map(
        NativeDnsInterfaceSettings3 settings,
        DnsAddressFamily family)
    {
        EnsureFamilyFlag(settings.Flags, family);
        var nameServer = ReadString(settings.NameServer);
        var profileNameServer = ReadString(settings.ProfileNameServer);
        return new DnsInterfaceFamilySettingsSnapshot
        {
            AddressFamily = family,
            ApiVersion = DnsInterfaceSettingsApiVersion.Version3,
            ReturnedFlags = settings.Flags,
            Domain = ReadString(settings.Domain),
            NameServer = nameServer,
            SearchList = ReadString(settings.SearchList),
            RegistrationEnabled = settings.RegistrationEnabled,
            RegisterAdapterName = settings.RegisterAdapterName,
            EnableLlmnr = settings.EnableLlmnr,
            QueryAdapterName = settings.QueryAdapterName,
            ProfileNameServer = profileNameServer,
            DisableUnconstrainedQueries = settings.DisableUnconstrainedQueries,
            SupplementalSearchList = ReadString(settings.SupplementalSearchList),
            ServerProperties = ReadProperties(
                settings.ServerPropertyCount,
                settings.ServerProperties,
                nameServer),
            ProfileServerProperties = ReadProperties(
                settings.ProfileServerPropertyCount,
                settings.ProfileServerProperties,
                profileNameServer),
        };
    }

    private static DnsInterfaceFamilySettingsSnapshot Map(
        NativeDnsInterfaceSettings4 settings,
        DnsAddressFamily family)
    {
        EnsureFamilyFlag(settings.Flags, family);
        var nameServer = ReadString(settings.NameServer);
        var profileNameServer = ReadString(settings.ProfileNameServer);
        return new DnsInterfaceFamilySettingsSnapshot
        {
            AddressFamily = family,
            ApiVersion = DnsInterfaceSettingsApiVersion.Version4,
            ReturnedFlags = settings.Flags,
            Domain = ReadString(settings.Domain),
            NameServer = nameServer,
            SearchList = ReadString(settings.SearchList),
            RegistrationEnabled = settings.RegistrationEnabled,
            RegisterAdapterName = settings.RegisterAdapterName,
            EnableLlmnr = settings.EnableLlmnr,
            QueryAdapterName = settings.QueryAdapterName,
            ProfileNameServer = profileNameServer,
            DisableUnconstrainedQueries = settings.DisableUnconstrainedQueries,
            SupplementalSearchList = ReadString(settings.SupplementalSearchList),
            ServerProperties = ReadProperties(
                settings.ServerPropertyCount,
                settings.ServerProperties,
                nameServer),
            ProfileServerProperties = ReadProperties(
                settings.ProfileServerPropertyCount,
                settings.ProfileServerProperties,
                profileNameServer),
            EncryptedDnsAdapterFlags = settings.EncryptedDnsAdapterFlags,
        };
    }

    private static unsafe ImmutableArray<DnsServerPropertySnapshot> ReadProperties(
        uint count,
        nint pointer,
        string? serverList)
    {
        if (count == 0)
        {
            if (pointer != 0)
            {
                throw new InvalidDataException(
                    "The DNS property pointer is non-null for an empty array.");
            }

            return [];
        }

        if (count > MaximumServerProperties || pointer == 0)
        {
            throw new InvalidDataException("The DNS property array is invalid.");
        }

        var serverCount = CountServers(serverList);
        var properties = new ReadOnlySpan<NativeDnsServerProperty>(
            (void*)pointer,
            checked((int)count));
        var builder = ImmutableArray.CreateBuilder<DnsServerPropertySnapshot>(
            properties.Length);
        var indexes = new HashSet<uint>();
        foreach (var property in properties)
        {
            if (property.Version != DnsNativeConstants.ServerPropertyVersion1
                || property.ServerIndex >= serverCount
                || !indexes.Add(property.ServerIndex)
                || property.Property == 0)
            {
                throw new InvalidDataException(
                    "A DNS server property returned by Windows is invalid.");
            }

            builder.Add(property.Type switch
            {
                (int)DnsServerPropertyKind.DnsOverHttps => MapDoh(property),
                (int)DnsServerPropertyKind.DnsOverTls => MapDot(property),
                _ => throw new InvalidDataException(
                    "Windows returned an unsupported DNS server property."),
            });
        }

        return builder.MoveToImmutable();
    }

    private static unsafe DnsServerPropertySnapshot MapDoh(
        NativeDnsServerProperty property)
    {
        var settings = *(NativeDnsDohServerSettings*)property.Property;
        return new DnsServerPropertySnapshot
        {
            Version = property.Version,
            ServerIndex = property.ServerIndex,
            Kind = DnsServerPropertyKind.DnsOverHttps,
            DnsOverHttps = new DnsOverHttpsSettingsSnapshot(
                ReadString(settings.Template),
                settings.Flags),
        };
    }

    private static unsafe DnsServerPropertySnapshot MapDot(
        NativeDnsServerProperty property)
    {
        var settings = *(NativeDnsDotServerSettings*)property.Property;
        return new DnsServerPropertySnapshot
        {
            Version = property.Version,
            ServerIndex = property.ServerIndex,
            Kind = DnsServerPropertyKind.DnsOverTls,
            DnsOverTls = new DnsOverTlsSettingsSnapshot(
                ReadString(settings.Hostname),
                settings.Flags,
                settings.Port),
        };
    }

    private static string? ReadString(nint pointer)
    {
        if (pointer == 0)
        {
            return null;
        }

        var value = Marshal.PtrToStringUni(pointer)
            ?? throw new InvalidDataException("Windows returned an invalid DNS string.");
        if (value.Length > MaximumNativeStringLength)
        {
            throw new InvalidDataException("A Windows DNS string is too long.");
        }

        return value;
    }

    private static uint CountServers(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return 0;
        }

        return checked((uint)value.Split(
            [',', ' ', '\t', '\r', '\n'],
            StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Length);
    }

    private static void EnsureFamilyFlag(ulong flags, DnsAddressFamily family)
    {
        var ipv6 = (flags & DnsNativeConstants.SettingIpv6) != 0;
        if (ipv6 != (family == DnsAddressFamily.Ipv6))
        {
            throw new InvalidDataException(
                "Windows did not preserve the requested DNS address-family selector.");
        }
    }

    private static bool ContainsDot(
        ImmutableArray<DnsServerPropertySnapshot> properties)
    {
        return !properties.IsDefaultOrEmpty
            && properties.Any(static item =>
                item.Kind == DnsServerPropertyKind.DnsOverTls);
    }

    [LibraryImport("iphlpapi.dll", EntryPoint = "GetInterfaceDnsSettings")]
    private static partial uint GetInterfaceDnsSettings3(
        Guid interfaceGuid,
        ref NativeDnsInterfaceSettings3 settings);

    [LibraryImport("iphlpapi.dll", EntryPoint = "GetInterfaceDnsSettings")]
    private static partial uint GetInterfaceDnsSettings4(
        Guid interfaceGuid,
        ref NativeDnsInterfaceSettings4 settings);

    [LibraryImport("iphlpapi.dll", EntryPoint = "FreeInterfaceDnsSettings")]
    private static partial void FreeInterfaceDnsSettings3(
        ref NativeDnsInterfaceSettings3 settings);

    [LibraryImport("iphlpapi.dll", EntryPoint = "FreeInterfaceDnsSettings")]
    private static partial void FreeInterfaceDnsSettings4(
        ref NativeDnsInterfaceSettings4 settings);

    [LibraryImport("iphlpapi.dll", EntryPoint = "SetInterfaceDnsSettings")]
    private static partial uint SetInterfaceDnsSettings3(
        Guid interfaceGuid,
        in NativeDnsInterfaceSettings3 settings);

    [LibraryImport("iphlpapi.dll", EntryPoint = "SetInterfaceDnsSettings")]
    private static partial uint SetInterfaceDnsSettings4(
        Guid interfaceGuid,
        in NativeDnsInterfaceSettings4 settings);
}
