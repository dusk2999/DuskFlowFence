using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Principal;
using DuskFlowFence.Network.Abstractions;
using DuskFlowFence.Network.Abstractions.Dns;
using DuskFlowFence.Network.Abstractions.Routing;
using DuskFlowFence.Network.Windows;
using DuskFlowFence.Network.Windows.Dns;
using DuskFlowFence.Network.Windows.Dns.Native;

namespace DuskFlowFence.Tests.Integration.Network;

[TestClass]
public sealed class WindowsDnsAndRouteTests
{
    [TestMethod]
    public async Task GetInterfaceDnsSettingsCapturesBothFamiliesWithoutWriting()
    {
        var target = await GetActiveInterfaceAsync(requireIpv6: false);
        var platform = new WindowsDnsSettingsPlatform();

        var first = await platform.CaptureAsync(target.InterfaceGuid!.Value);
        var second = await platform.CaptureAsync(target.InterfaceGuid.Value);

        Assert.AreEqual(DnsAddressFamily.Ipv4, first.Ipv4.AddressFamily);
        Assert.AreEqual(DnsAddressFamily.Ipv6, first.Ipv6.AddressFamily);
        Assert.AreEqual(first.Ipv4.ApiVersion, first.Ipv6.ApiVersion);
        Assert.IsGreaterThanOrEqualTo(
            (int)DnsInterfaceSettingsApiVersion.Version3,
            (int)first.Ipv4.ApiVersion);
        Assert.AreEqual(0UL, first.Ipv4.ReturnedFlags & 1UL);
        Assert.AreEqual(1UL, first.Ipv6.ReturnedFlags & 1UL);
        Assert.IsTrue(DnsManagedFamilySettingsComparer.Instance.Equals(
            first.Ipv4,
            second.Ipv4));
        Assert.IsTrue(DnsManagedFamilySettingsComparer.Instance.Equals(
            first.Ipv6,
            second.Ipv6));
    }

    [TestMethod]
    public void NativeDnsStructuresMatchTheWindowsX64Abi()
    {
        Assert.IsTrue(WindowsDnsNative.HasExpectedX64Layout());
    }

    [TestMethod]
    public async Task SetInterfaceDnsSettingsDoesNotReportSuccessForUnknownInterface()
    {
        var platform = new WindowsDnsSettingsPlatform();
        var intended = new DnsInterfaceFamilySettingsSnapshot
        {
            AddressFamily = DnsAddressFamily.Ipv4,
            ApiVersion = DnsInterfaceSettingsApiVersion.Version4,
            ReturnedFlags = 0,
            NameServer = IPAddress.Loopback.ToString(),
            ProfileNameServer = IPAddress.Loopback.ToString(),
            RegistrationEnabled = 0,
            RegisterAdapterName = 0,
            EnableLlmnr = 0,
            QueryAdapterName = 0,
            DisableUnconstrainedQueries = 0,
        };

        var exception = await Assert.ThrowsExactlyAsync<WindowsDnsSettingsException>(async () =>
        {
            await platform.WriteManagedSettingsAsync(Guid.NewGuid(), intended);
        });

        Assert.AreNotEqual(0U, exception.NativeErrorCode);
    }

    [TestMethod]
    public async Task GetBestRoute2VerifiesIpv4LuidIndexAndSource()
    {
        var target = await GetActiveInterfaceAsync(requireIpv6: false);
        var source = target.GetPreferredSourceAddress(AddressFamily.InterNetwork)
            ?? throw new AssertInconclusiveException(
                "No active interface exposes an IPv4 source address.");
        var resolver = new WindowsBestRouteResolver();

        var route = resolver.GetBestRoute(new BestRouteQuery(
            target.InterfaceLuid,
            target.Ipv4Index,
            source,
            IPAddress.Parse("1.1.1.1")));

        Assert.IsTrue(route.Succeeded, $"Native error: 0x{route.NativeErrorCode:X8}");
        Assert.AreEqual(target.InterfaceLuid, route.InterfaceLuid);
        Assert.AreEqual(target.Ipv4Index, route.InterfaceIndex);
        Assert.AreEqual(source, route.BestSourceAddress);
    }

    [TestMethod]
    public async Task GetBestRoute2VerifiesIpv6WhenTheMachineHasAnIpv6DefaultRoute()
    {
        var target = await GetActiveInterfaceAsync(requireIpv6: true);
        var source = target.GetPreferredSourceAddress(AddressFamily.InterNetworkV6)
            ?? throw new AssertInconclusiveException(
                "No active interface exposes an IPv6 source address.");
        var resolver = new WindowsBestRouteResolver();

        var route = resolver.GetBestRoute(new BestRouteQuery(
            target.InterfaceLuid,
            target.Ipv6Index,
            source,
            IPAddress.Parse("2606:4700:4700::1111")));

        Assert.IsTrue(route.Succeeded, $"Native error: 0x{route.NativeErrorCode:X8}");
        Assert.AreEqual(target.InterfaceLuid, route.InterfaceLuid);
        Assert.AreEqual(target.Ipv6Index, route.InterfaceIndex);
        CollectionAssert.AreEqual(
            source.GetAddressBytes(),
            route.BestSourceAddress!.GetAddressBytes());
    }

    [TestMethod]
    public async Task GetBestRoute2MarshalsIpv6OnTheLoopbackInterface()
    {
        var inventory = await new WindowsNetworkInventory().CaptureAsync();
        var loopback = inventory.Interfaces.FirstOrDefault(static item =>
            item.MediaKind == NetworkMediaKind.Loopback
            && item.InterfaceLuid is not null and not 0
            && item.Ipv6Index is > 0
            && item.GetPreferredSourceAddress(AddressFamily.InterNetworkV6) is not null)
            ?? throw new AssertInconclusiveException(
                "The Windows IPv6 loopback interface is unavailable.");
        var source = loopback.GetPreferredSourceAddress(AddressFamily.InterNetworkV6)!;
        var resolver = new WindowsBestRouteResolver();

        var route = resolver.GetBestRoute(new BestRouteQuery(
            loopback.InterfaceLuid,
            loopback.Ipv6Index,
            source,
            IPAddress.IPv6Loopback));

        Assert.IsTrue(route.Succeeded, $"Native error: 0x{route.NativeErrorCode:X8}");
        Assert.AreEqual(loopback.InterfaceLuid, route.InterfaceLuid);
        Assert.AreEqual(loopback.Ipv6Index, route.InterfaceIndex);
        CollectionAssert.AreEqual(
            source.GetAddressBytes(),
            route.BestSourceAddress!.GetAddressBytes());
    }

    [TestMethod]
    public async Task ElevatedDnsWriteRestoreTestRequiresExplicitInterfaceOptIn()
    {
        var optIn = Environment.GetEnvironmentVariable(
            "DUSKFLOWFENCE_ALLOW_DNS_MUTATION");
        var interfaceText = Environment.GetEnvironmentVariable(
            "DUSKFLOWFENCE_DNS_WRITE_TEST_INTERFACE_GUID");
        if (!string.Equals(optIn, "I_UNDERSTAND", StringComparison.Ordinal)
            || !Guid.TryParse(interfaceText, out _))
        {
            Assert.Inconclusive(
                "DNS writes are intentionally skipped. Set both explicit mutation "
                + "environment variables on an isolated elevated test adapter.");
        }

        var interfaceGuid = Guid.Parse(interfaceText!);

        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        if (!principal.IsInRole(WindowsBuiltInRole.Administrator))
        {
            Assert.Inconclusive(
                "SetInterfaceDnsSettings requires an elevated administrator test process.");
        }

        var platform = new WindowsDnsSettingsPlatform();
        var sink = new MemoryCheckpointSink();
        var coordinator = new DnsSettingsTransactionCoordinator(platform, sink);
        DnsTransactionCheckpoint? applied = null;
        try
        {
            applied = await coordinator.ApplyLoopbackAsync([interfaceGuid]);
            Assert.AreEqual(DnsTransactionPhase.Applied, applied.Phase);
        }
        finally
        {
            if (applied is not null)
            {
                var restored = await coordinator.RestoreAsync(applied);
                Assert.AreEqual(DnsTransactionPhase.Restored, restored.Phase);
            }
        }
    }

    private static async Task<NetworkInterfaceSnapshot> GetActiveInterfaceAsync(
        bool requireIpv6)
    {
        var inventory = await new WindowsNetworkInventory().CaptureAsync();
        var target = inventory.Interfaces.FirstOrDefault(item =>
            item.InterfaceGuid is not null
            && item.InterfaceLuid is not null and not 0
            && !item.IsKnownVirtual
            && item.LinkState == NetworkLinkState.Up
            && (requireIpv6 ? item.HasIpv6DefaultRoute : item.HasIpv4DefaultRoute)
            && item.GetPreferredSourceAddress(requireIpv6
                ? AddressFamily.InterNetworkV6
                : AddressFamily.InterNetwork) is not null);
        return target ?? throw new AssertInconclusiveException(
            requireIpv6
                ? "No physical interface currently has an IPv6 default route."
                : "No physical interface currently has an IPv4 default route.");
    }

    private sealed class MemoryCheckpointSink : IDnsTransactionCheckpointSink
    {
        public ValueTask PersistAsync(
            DnsTransactionCheckpoint checkpoint,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.CompletedTask;
        }
    }
}
