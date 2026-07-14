using System.Collections.Immutable;
using System.Net;
using DuskFlowFence.Network.Abstractions;
using DuskFlowFence.Network.Windows;

namespace DuskFlowFence.Tests.Integration.Network;

[TestClass]
public sealed class PhysicalNetworkTopologyFingerprintTests
{
    [TestMethod]
    public void ManagedTunAddressChangesDoNotMasqueradeAsPhysicalTopologyChanges()
    {
        var physical = CreateInterface(
            "wifi",
            NetworkMediaKind.WirelessLan,
            knownVirtual: false,
            ssid: "phone-hotspot",
            address: "192.168.43.20",
            gateway: "192.168.43.1");
        var before = new NetworkInventorySnapshot(
            DateTimeOffset.UtcNow,
            [physical, CreateTun("172.30.0.1")]);
        var after = new NetworkInventorySnapshot(
            DateTimeOffset.UtcNow.AddSeconds(1),
            [physical, CreateTun("172.31.0.1")]);

        Assert.AreEqual(
            PhysicalNetworkTopologyFingerprint.Create(before),
            PhysicalNetworkTopologyFingerprint.Create(after));
    }

    [TestMethod]
    public void SameWifiAdapterChangingFromPhoneToCampusChangesPhysicalFingerprint()
    {
        var before = new NetworkInventorySnapshot(
            DateTimeOffset.UtcNow,
            [CreateInterface(
                "wifi",
                NetworkMediaKind.WirelessLan,
                knownVirtual: false,
                ssid: "phone-hotspot",
                address: "192.168.43.20",
                gateway: "192.168.43.1")]);
        var after = new NetworkInventorySnapshot(
            DateTimeOffset.UtcNow.AddSeconds(1),
            [CreateInterface(
                "wifi",
                NetworkMediaKind.WirelessLan,
                knownVirtual: false,
                ssid: "aygxy",
                address: "172.16.206.20",
                gateway: "172.16.206.1")]);

        Assert.AreNotEqual(
            PhysicalNetworkTopologyFingerprint.Create(before),
            PhysicalNetworkTopologyFingerprint.Create(after));
    }

    [TestMethod]
    public void WiredUsbTetheringRemainsPartOfPhysicalTopologyFingerprint()
    {
        var before = new NetworkInventorySnapshot(
            DateTimeOffset.UtcNow,
            [CreateInterface(
                "usb-tether",
                NetworkMediaKind.WiredEthernet,
                knownVirtual: false,
                ssid: null,
                address: "192.168.42.20",
                gateway: "192.168.42.1")]);
        var after = new NetworkInventorySnapshot(
            DateTimeOffset.UtcNow.AddSeconds(1),
            [CreateInterface(
                "usb-tether",
                NetworkMediaKind.WiredEthernet,
                knownVirtual: false,
                ssid: null,
                address: "172.16.206.20",
                gateway: "172.16.206.1")]);

        Assert.AreNotEqual(
            PhysicalNetworkTopologyFingerprint.Create(before),
            PhysicalNetworkTopologyFingerprint.Create(after));
    }

    private static NetworkInterfaceSnapshot CreateTun(string address) =>
        CreateInterface(
            "expected-tun",
            NetworkMediaKind.Tunnel,
            knownVirtual: true,
            ssid: null,
            address,
            gateway: "0.0.0.0");

    private static NetworkInterfaceSnapshot CreateInterface(
        string stableId,
        NetworkMediaKind mediaKind,
        bool knownVirtual,
        string? ssid,
        string address,
        string gateway) => new()
        {
            StableId = stableId,
            InterfaceGuid = Guid.Parse("11111111-1111-1111-1111-111111111111"),
            InterfaceLuid = knownVirtual ? 99UL : 7UL,
            FriendlyName = stableId,
            Description = stableId,
            MediaKind = mediaKind,
            LinkState = NetworkLinkState.Up,
            IsKnownVirtual = knownVirtual,
            Ssid = ssid,
            PhysicalAddress = knownVirtual
            ? ImmutableArray<byte>.Empty
            : ImmutableArray.Create<byte>(0x02, 0, 0, 0, 0, 7),
            UnicastAddresses =
        [
            new NetworkAddressSnapshot(
                IPAddress.Parse(address),
                24,
                IsDnsEligible: true,
                IsTransient: false),
        ],
            GatewayAddresses = [IPAddress.Parse(gateway)],
            Routes =
        [
            new NetworkRouteSnapshot(
                IPAddress.Any,
                PrefixLength: 0,
                IPAddress.Parse(gateway),
                System.Net.Sockets.AddressFamily.InterNetwork,
                Metric: 10,
                Protocol: 0,
                IsAutoConfigured: true),
        ],
        };
}
