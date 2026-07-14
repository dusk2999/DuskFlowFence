using System.Collections.Immutable;
using System.Runtime.InteropServices;
using DuskFlowFence.Network.Abstractions.Dns;

namespace DuskFlowFence.Network.Windows.Dns.Native;

internal sealed unsafe class DnsNativeSettingsArena : IDisposable
{
    private const int MaximumProperties = 64;
    private const int MaximumStringLength = 8192;
    private readonly List<nint> _allocations = [];
    private bool _disposed;

    public nint AddRequiredString(string? value)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        value ??= string.Empty;
        if (value.Length > MaximumStringLength)
        {
            throw new InvalidDataException("A DNS setting string is too long.");
        }

        var bytes = checked((nuint)((value.Length + 1) * sizeof(char)));
        var pointer = (char*)NativeMemory.AllocZeroed(bytes);
        if (pointer is null)
        {
            throw new InvalidOperationException(
                "Unable to allocate native DNS string memory.");
        }

        value.AsSpan().CopyTo(new Span<char>(pointer, value.Length));
        _allocations.Add((nint)pointer);
        return (nint)pointer;
    }

    public NativeDnsPropertyArray AddProperties(
        ImmutableArray<DnsServerPropertySnapshot> properties,
        string? serverList)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (properties.IsDefaultOrEmpty)
        {
            return default;
        }

        if (properties.Length > MaximumProperties)
        {
            throw new InvalidDataException("The DNS server property limit was exceeded.");
        }

        var serverCount = CountServers(serverList);
        if (serverCount == 0
            || properties.Any(item => item.ServerIndex >= serverCount)
            || properties.Select(static item => item.ServerIndex).Distinct().Count()
                != properties.Length)
        {
            throw new InvalidDataException(
                "A DNS server property does not map to exactly one configured server.");
        }

        var pointer = (NativeDnsServerProperty*)NativeMemory.AllocZeroed(
            checked((nuint)(properties.Length * sizeof(NativeDnsServerProperty))));
        if (pointer is null)
        {
            throw new InvalidOperationException(
                "Unable to allocate native DNS property memory.");
        }

        _allocations.Add((nint)pointer);
        for (var index = 0; index < properties.Length; index++)
        {
            var property = properties[index];
            if (property.Version != DnsNativeConstants.ServerPropertyVersion1)
            {
                throw new InvalidDataException(
                    "The DNS server property version is unsupported.");
            }

            pointer[index] = new NativeDnsServerProperty
            {
                Version = property.Version,
                ServerIndex = property.ServerIndex,
                Type = (int)property.Kind,
                Property = property.Kind switch
                {
                    DnsServerPropertyKind.DnsOverHttps => AddDoh(property),
                    DnsServerPropertyKind.DnsOverTls => AddDot(property),
                    _ => throw new InvalidDataException(
                        "The DNS server property kind is unsupported."),
                },
            };
        }

        return new NativeDnsPropertyArray(
            checked((uint)properties.Length),
            (nint)pointer);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        for (var index = _allocations.Count - 1; index >= 0; index--)
        {
            NativeMemory.Free((void*)_allocations[index]);
        }

        _allocations.Clear();
        _disposed = true;
    }

    private nint AddDoh(DnsServerPropertySnapshot property)
    {
        if (property.DnsOverHttps is not { } settings
            || property.DnsOverTls is not null)
        {
            throw new InvalidDataException("The DoH property payload is invalid.");
        }

        var pointer = (NativeDnsDohServerSettings*)NativeMemory.AllocZeroed(
            (nuint)sizeof(NativeDnsDohServerSettings));
        if (pointer is null)
        {
            throw new InvalidOperationException(
                "Unable to allocate native DoH settings memory.");
        }

        _allocations.Add((nint)pointer);
        *pointer = new NativeDnsDohServerSettings
        {
            Template = AddRequiredString(settings.Template),
            Flags = settings.Flags,
        };
        return (nint)pointer;
    }

    private nint AddDot(DnsServerPropertySnapshot property)
    {
        if (property.DnsOverTls is not { } settings
            || property.DnsOverHttps is not null)
        {
            throw new InvalidDataException("The DoT property payload is invalid.");
        }

        var pointer = (NativeDnsDotServerSettings*)NativeMemory.AllocZeroed(
            (nuint)sizeof(NativeDnsDotServerSettings));
        if (pointer is null)
        {
            throw new InvalidOperationException(
                "Unable to allocate native DoT settings memory.");
        }

        _allocations.Add((nint)pointer);
        *pointer = new NativeDnsDotServerSettings
        {
            Hostname = AddRequiredString(settings.Hostname),
            Flags = settings.Flags,
            Port = settings.Port,
        };
        return (nint)pointer;
    }

    private static uint CountServers(string? serverList)
    {
        if (string.IsNullOrWhiteSpace(serverList))
        {
            return 0;
        }

        return checked((uint)serverList.Split(
            [',', ' ', '\t', '\r', '\n'],
            StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Length);
    }
}

internal readonly record struct NativeDnsPropertyArray(uint Count, nint Pointer);
