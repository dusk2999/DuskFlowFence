using System.Runtime.Versioning;
using DuskFlowFence.Network.Abstractions.Dns;
using DuskFlowFence.Network.Windows.Dns.Native;

namespace DuskFlowFence.Network.Windows.Dns;

/// <remarks>
/// SetInterfaceDnsSettings has no PolicyStore parameter. Durability and exact
/// rollback are therefore provided by DnsSettingsTransactionCoordinator and
/// its mandatory checkpoint sink, rather than by an OS ActiveStore selector.
/// </remarks>
[SupportedOSPlatform("windows")]
public sealed class WindowsDnsSettingsPlatform : IDnsSettingsPlatform
{
    public ValueTask<DnsInterfaceSettingsSnapshot> CaptureAsync(
        Guid interfaceGuid,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (interfaceGuid == Guid.Empty)
        {
            throw new ArgumentException(
                "The interface GUID must not be empty.",
                nameof(interfaceGuid));
        }

        var ipv4 = WindowsDnsNative.Capture(interfaceGuid, DnsAddressFamily.Ipv4);
        cancellationToken.ThrowIfCancellationRequested();
        var ipv6 = WindowsDnsNative.Capture(interfaceGuid, DnsAddressFamily.Ipv6);
        if (ipv4.ApiVersion != ipv6.ApiVersion)
        {
            throw new InvalidDataException(
                "Windows returned different DNS API versions for the two address families.");
        }

        return ValueTask.FromResult(new DnsInterfaceSettingsSnapshot
        {
            InterfaceGuid = interfaceGuid,
            Ipv4 = ipv4,
            Ipv6 = ipv6,
            CapturedAt = DateTimeOffset.UtcNow,
        });
    }

    public ValueTask WriteManagedSettingsAsync(
        Guid interfaceGuid,
        DnsInterfaceFamilySettingsSnapshot settings,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (interfaceGuid == Guid.Empty)
        {
            throw new ArgumentException(
                "The interface GUID must not be empty.",
                nameof(interfaceGuid));
        }

        ArgumentNullException.ThrowIfNull(settings);
        WindowsDnsNative.WriteManaged(interfaceGuid, settings);
        return ValueTask.CompletedTask;
    }
}
