using System.Net;
using System.Net.Sockets;
using DuskFlowFence.Network.Abstractions;
using DuskFlowFence.Network.Windows;

namespace DuskFlowFence.Tests.Integration.Network;

[TestClass]
public sealed class WindowsNetworkInventoryTests
{
    [TestMethod]
    public async Task CaptureReturnsStableImmutableAdapterFacts()
    {
        var inventory = new WindowsNetworkInventory();

        var snapshot = await inventory.CaptureAsync();

        Assert.IsNotEmpty(snapshot.Interfaces);
        Assert.IsTrue(snapshot.Interfaces.All(
            static item => !string.IsNullOrWhiteSpace(item.StableId)));
        Assert.AreEqual(
            snapshot.Interfaces.Length,
            snapshot.Interfaces
                .Select(static item => item.StableId)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count());
        Assert.IsTrue(snapshot.Interfaces.All(
            item => item.ObservedAt == snapshot.CapturedAt));
        Assert.IsTrue(snapshot.Interfaces.All(
            static item => Enum.IsDefined(item.ConnectivityLevelHint)));
    }

    [TestMethod]
    [DataRow(0, NetworkConnectivityLevelHint.Unknown)]
    [DataRow(1, NetworkConnectivityLevelHint.None)]
    [DataRow(2, NetworkConnectivityLevelHint.LocalAccess)]
    [DataRow(3, NetworkConnectivityLevelHint.InternetAccess)]
    [DataRow(4, NetworkConnectivityLevelHint.ConstrainedInternetAccess)]
    [DataRow(5, NetworkConnectivityLevelHint.Hidden)]
    public void NativeConnectivityLevelsMapExactly(
        int nativeLevel,
        NetworkConnectivityLevelHint expected)
    {
        Assert.AreEqual(
            expected,
            WindowsConnectivityHintReader.MapNativeResult(0, nativeLevel));
    }

    [TestMethod]
    public void FailedOrUnrecognizedNativeConnectivityReadStaysUnknown()
    {
        Assert.AreEqual(
            NetworkConnectivityLevelHint.Unknown,
            WindowsConnectivityHintReader.MapNativeResult(1168, 3));
        Assert.AreEqual(
            NetworkConnectivityLevelHint.Unknown,
            WindowsConnectivityHintReader.MapNativeResult(0, int.MaxValue));
    }

    [TestMethod]
    public async Task CaptureStoresConnectivityHintReturnedForEachIndexedInterface()
    {
        var reader = new FixedConnectivityHintReader(
            NetworkConnectivityLevelHint.InternetAccess);
        var inventory = new WindowsNetworkInventory(
            new WindowsSsidReader(),
            new WindowsRouteReader(),
            reader);

        var snapshot = await inventory.CaptureAsync();
        var indexedInterfaces = snapshot.Interfaces.Where(static item =>
                item.Ipv4Index is > 0 || item.Ipv6Index is > 0)
            .ToArray();

        Assert.IsNotEmpty(indexedInterfaces);
        Assert.IsTrue(indexedInterfaces.All(static item =>
            item.ConnectivityLevelHint == NetworkConnectivityLevelHint.InternetAccess));
        Assert.IsGreaterThanOrEqualTo(indexedInterfaces.Length, reader.CallCount);
    }

    [TestMethod]
    public async Task CaptureIncludesRoutesForActivePhysicalAdapter()
    {
        var inventory = new WindowsNetworkInventory();

        var snapshot = await inventory.CaptureAsync();

        var activePhysical = snapshot.Interfaces.Where(static item =>
                item.LinkState == NetworkLinkState.Up
                && !item.IsKnownVirtual
                && item.MediaKind != NetworkMediaKind.Loopback
                && !item.UnicastAddresses.IsDefaultOrEmpty)
            .ToArray();
        Assert.IsNotEmpty(activePhysical);
        Assert.IsTrue(activePhysical.Any(static item => !item.Routes.IsDefaultOrEmpty));
    }

    [TestMethod]
    [DataRow("xray_tun", "Xray TUN adapter", NetworkMediaKind.Unknown)]
    [DataRow("Local Area Connection", "xray_tun", NetworkMediaKind.WiredEthernet)]
    [DataRow("singbox_tun", "Ethernet adapter", NetworkMediaKind.WiredEthernet)]
    public void ManagedTunIdentityIsVirtualEvenWhenWindowsReportsPhysicalMedia(
        string name,
        string description,
        NetworkMediaKind mediaKind)
    {
        Assert.IsTrue(WindowsNetworkInventory.IsKnownVirtualIdentity(
            name,
            description,
            mediaKind));
    }

    [TestMethod]
    public void UsbTetheringIdentityRemainsPhysical()
    {
        Assert.IsFalse(WindowsNetworkInventory.IsKnownVirtualIdentity(
            "Remote NDIS based Internet Sharing Device",
            "USB Ethernet/RNDIS Gadget",
            NetworkMediaKind.WiredEthernet));
    }

    [TestMethod]
    public async Task CancelledCaptureDoesNotReadPartialState()
    {
        var inventory = new WindowsNetworkInventory();
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        await Assert.ThrowsExactlyAsync<OperationCanceledException>(async () =>
        {
            await inventory.CaptureAsync(cancellation.Token);
        });
    }

    [TestMethod]
    public async Task HttpsProbeRejectsUnpinnedDestination()
    {
        var probe = new WindowsInterfaceProbe();
        var request = new HttpsProbeRequest
        {
            Binding = new InterfaceBinding(
                Guid.NewGuid(),
                1,
                1,
                IPAddress.Loopback,
                IPAddress.IPv6Loopback),
            Uri = new Uri("https://example.invalid/health", UriKind.Absolute),
            PinnedAddresses = [],
        };

        var result = await probe.ProbeHttpsAsync(request);

        Assert.AreEqual(InterfaceProbeOutcome.InvalidRequest, result.Outcome);
    }

    [TestMethod]
    public async Task IcmpProbeRejectsIpv6UntilSourceBoundIcmpV6IsImplemented()
    {
        var probe = new WindowsInterfaceProbe();
        var request = new IcmpProbeRequest(
            new InterfaceBinding(
                Guid.NewGuid(),
                1,
                1,
                IPAddress.Loopback,
                IPAddress.IPv6Loopback),
            IPAddress.IPv6Loopback,
            TimeSpan.FromSeconds(1));

        var result = await probe.ProbeIcmpAsync(request);

        Assert.AreEqual(
            InterfaceProbeOutcome.UnsupportedAddressFamily,
            result.Outcome);
    }

    [TestMethod]
    public async Task IcmpProbeUsesExplicitIpv4SourceAddress()
    {
        var probe = new WindowsInterfaceProbe();
        var request = new IcmpProbeRequest(
            new InterfaceBinding(
                Guid.NewGuid(),
                1,
                1,
                IPAddress.Loopback,
                IPAddress.IPv6Loopback),
            IPAddress.Loopback,
            TimeSpan.FromSeconds(1));

        var result = await probe.ProbeIcmpAsync(request);

        Assert.IsTrue(result.Succeeded, result.ErrorCode);
    }

    private sealed class FixedConnectivityHintReader(
        NetworkConnectivityLevelHint result) : IWindowsConnectivityHintReader
    {
        private int _callCount;

        public int CallCount => Volatile.Read(ref _callCount);

        public NetworkConnectivityLevelHint Read(uint interfaceIndex)
        {
            Interlocked.Increment(ref _callCount);
            return result;
        }
    }
}
