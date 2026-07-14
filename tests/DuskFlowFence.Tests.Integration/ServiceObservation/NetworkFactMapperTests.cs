using System.Collections.Immutable;
using System.Net;
using DuskFlowFence.Domain;
using DuskFlowFence.Network.Abstractions;
using DuskFlowFence.Service.Observation;

namespace DuskFlowFence.Tests.Integration.ServiceObservation;

[TestClass]
public sealed class NetworkFactMapperTests
{
    [TestMethod]
    public void MapperRecognizesUsbCampusEvidenceWithoutAssumingEthernetRole()
    {
        var source = CreateInterface() with
        {
            IsLikelyUsbTether = true,
            PhysicalAddress = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        };
        var mapper = new NetworkFactMapper(
            new FixedMemoryLookup(RememberedInterfaceRole.Mobile),
            new NetworkFingerprintFactory(new byte[32]));
        var health = new Dictionary<string, InterfaceHealthFacts>
        {
            [source.StableId] = new(
                HealthStatus.Healthy,
                HealthStatus.Healthy,
                HealthStatus.Healthy,
                DateTimeOffset.UtcNow),
        };

        var mapped = mapper.Map(
            new NetworkInventorySnapshot(DateTimeOffset.UtcNow, [source]),
            health);
        var classification = InterfaceClassifier.Classify(
            mapped,
            InterfaceClassifierOptions.Default);

        Assert.HasCount(1, mapped.Interfaces);
        Assert.AreEqual(
            NetworkMediaType.UsbTethering,
            mapped.Interfaces[0].Snapshot.MediaType);
        Assert.HasCount(1, classification.CampusInterfaces);
        Assert.IsEmpty(classification.SafeMobileInterfaces);
        Assert.AreNotEqual(
            Convert.ToHexString(source.PhysicalAddress.AsSpan()),
            mapped.Interfaces[0].Snapshot.Fingerprint!.MacAddressHash);
    }

    [TestMethod]
    public void MapperMarksOnlyKnownV2rayNTunAsExpected()
    {
        var source = CreateInterface() with
        {
            StableId = "tun",
            FriendlyName = "singbox_tun",
            Description = "sing-tun Tunnel",
            MediaKind = NetworkMediaKind.Virtual,
            IsKnownVirtual = true,
        };
        var mapper = new NetworkFactMapper(
            new FixedMemoryLookup(RememberedInterfaceRole.None),
            new NetworkFingerprintFactory(new byte[32]));

        var mapped = mapper.Map(
            new NetworkInventorySnapshot(DateTimeOffset.UtcNow, [source]),
            ImmutableDictionary<string, InterfaceHealthFacts>.Empty);

        Assert.IsTrue(mapped.Interfaces[0].Snapshot.IsExpectedV2rayNTun);
        Assert.IsTrue(mapped.Interfaces[0].Snapshot.IsTunInterface);
        Assert.IsFalse(mapped.Interfaces[0].Snapshot.IsVpnInterface);
    }

    private static NetworkInterfaceSnapshot CreateInterface()
    {
        return new NetworkInterfaceSnapshot
        {
            StableId = "adapter",
            InterfaceGuid = Guid.NewGuid(),
            InterfaceLuid = 100,
            Ipv4Index = 10,
            Ipv6Index = 10,
            FriendlyName = "USB Ethernet",
            Description = "Remote NDIS compatible device",
            MediaKind = NetworkMediaKind.WiredEthernet,
            LinkState = NetworkLinkState.Up,
            GatewayAddresses = [IPAddress.Parse("192.0.2.1")],
            DnsServerAddresses = [IPAddress.Parse("192.0.2.53")],
            UnicastAddresses =
            [
                new NetworkAddressSnapshot(
                    IPAddress.Parse("192.0.2.20"),
                    24,
                    true,
                    false),
            ],
            Routes =
            [
                new NetworkRouteSnapshot(
                    IPAddress.Any,
                    0,
                    IPAddress.Parse("192.0.2.1"),
                    System.Net.Sockets.AddressFamily.InterNetwork,
                    25,
                    3,
                    true),
            ],
            ObservedAt = DateTimeOffset.UtcNow,
        };
    }

    private sealed class FixedMemoryLookup(RememberedInterfaceRole role)
        : INetworkMemoryLookup
    {
        public NetworkMemoryMatch Match(NetworkInterfaceSnapshot snapshot)
        {
            return new NetworkMemoryMatch(
                role,
                MatchesCampusFingerprint: false,
                MatchesMobileFingerprint: false);
        }
    }
}
