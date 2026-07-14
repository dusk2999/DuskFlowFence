using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;
using DuskFlowFence.Network.Abstractions;

namespace DuskFlowFence.Tests.Unit.Network;

[TestClass]
public sealed class NetworkSnapshotTests
{
    [TestMethod]
    public void PreferredSourceSkipsLinkLocalWhenRoutableAddressExists()
    {
        var snapshot = CreateSnapshot() with
        {
            UnicastAddresses =
            [
                new NetworkAddressSnapshot(
                    IPAddress.Parse("169.254.10.20"),
                    16,
                    true,
                    false),
                new NetworkAddressSnapshot(
                    IPAddress.Parse("192.0.2.20"),
                    24,
                    true,
                    false),
            ],
        };

        var source = snapshot.GetPreferredSourceAddress(AddressFamily.InterNetwork);

        Assert.AreEqual(IPAddress.Parse("192.0.2.20"), source);
    }

    [TestMethod]
    public void DefaultRouteFlagsRequireAnActualZeroLengthRoute()
    {
        var snapshot = CreateSnapshot() with
        {
            Routes =
            [
                new NetworkRouteSnapshot(
                    IPAddress.Any,
                    0,
                    IPAddress.Parse("192.0.2.1"),
                    AddressFamily.InterNetwork,
                    25,
                    3,
                    true),
                new NetworkRouteSnapshot(
                    IPAddress.Parse("2001:db8::"),
                    32,
                    IPAddress.IPv6Any,
                    AddressFamily.InterNetworkV6,
                    25,
                    3,
                    true),
            ],
        };

        Assert.IsTrue(snapshot.HasIpv4DefaultRoute);
        Assert.IsFalse(snapshot.HasIpv6DefaultRoute);
    }

    [TestMethod]
    public void InterfaceBindingCopiesOnlyExplicitSnapshotIdentityAndSources()
    {
        var interfaceGuid = Guid.NewGuid();
        var snapshot = CreateSnapshot() with
        {
            InterfaceGuid = interfaceGuid,
            InterfaceLuid = 1234,
            Ipv4Index = 42,
            Ipv6Index = 43,
            UnicastAddresses =
            [
                new NetworkAddressSnapshot(
                    IPAddress.Parse("192.0.2.42"),
                    24,
                    true,
                    false),
                new NetworkAddressSnapshot(
                    IPAddress.Parse("2001:db8::42"),
                    64,
                    true,
                    false),
            ],
        };

        var binding = InterfaceBinding.FromSnapshot(snapshot);

        Assert.AreEqual(interfaceGuid, binding.InterfaceGuid);
        Assert.AreEqual(1234UL, binding.InterfaceLuid);
        Assert.AreEqual(42, binding.Ipv4Index);
        Assert.AreEqual(43, binding.Ipv6Index);
        Assert.AreEqual(IPAddress.Parse("192.0.2.42"), binding.Ipv4SourceAddress);
        Assert.AreEqual(IPAddress.Parse("2001:db8::42"), binding.Ipv6SourceAddress);
    }

    [TestMethod]
    public void InterfaceBindingRejectsAnAdapterWithoutWindowsGuid()
    {
        var snapshot = CreateSnapshot();

        Assert.ThrowsExactly<ArgumentException>(() =>
            InterfaceBinding.FromSnapshot(snapshot));
    }

    private static NetworkInterfaceSnapshot CreateSnapshot()
    {
        return new NetworkInterfaceSnapshot
        {
            StableId = "test-interface",
            FriendlyName = "Test interface",
            Description = "Test adapter",
            MediaKind = NetworkMediaKind.WiredEthernet,
            LinkState = NetworkLinkState.Up,
            ObservedAt = DateTimeOffset.UtcNow,
            UnicastAddresses = ImmutableArray<NetworkAddressSnapshot>.Empty,
        };
    }
}
