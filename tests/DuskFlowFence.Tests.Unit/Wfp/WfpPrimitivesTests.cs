using System.Net;
using DuskFlowFence.Network.Abstractions.Wfp;

namespace DuskFlowFence.Tests.Unit.Wfp;

[TestClass]
public sealed class WfpPrimitivesTests
{
    [TestMethod]
    public void PrefixAcceptsCanonicalIpv4AndIpv6Networks()
    {
        var ipv4 = WfpIpPrefix.Parse("172.16.0.0/16");
        var ipv6 = WfpIpPrefix.Parse("2001:db8::/32");

        Assert.AreEqual(WfpAddressFamily.IPv4, ipv4.AddressFamily);
        Assert.AreEqual((byte)16, ipv4.PrefixLength);
        Assert.AreEqual(WfpAddressFamily.IPv6, ipv6.AddressFamily);
        Assert.AreEqual((byte)32, ipv6.PrefixLength);
    }

    [TestMethod]
    public void PrefixRejectsHostBitsAndIpv4MappedIpv6()
    {
        Assert.ThrowsExactly<ArgumentException>(() =>
            WfpIpPrefix.Parse("172.16.1.1/24"));
        Assert.ThrowsExactly<ArgumentException>(() =>
            new WfpIpPrefix(IPAddress.Parse("::ffff:192.0.2.1"), 128));
    }

    [TestMethod]
    public void ApplicationPathRejectsRelativeAndNonExecutablePaths()
    {
        Assert.ThrowsExactly<ArgumentException>(() =>
            new WfpApplicationPath("relative.exe"));
        Assert.ThrowsExactly<ArgumentException>(() =>
            new WfpApplicationPath(@"C:\DuskFlowFence\service.dll"));
    }

    [TestMethod]
    public void EndpointRequiresProtocolAppropriatePortAndFamily()
    {
        var ipv4 = WfpIpPrefix.Parse("192.0.2.1/32");
        var ipv6 = WfpIpPrefix.Parse("fe80::/64");

        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
            new WfpEndpointConstraint(ipv4, WfpIpProtocol.Tcp, remotePort: null));
        Assert.ThrowsExactly<ArgumentException>(() =>
            new WfpEndpointConstraint(ipv4, WfpIpProtocol.IcmpV6, remotePort: null));
        Assert.ThrowsExactly<ArgumentException>(() =>
            new WfpEndpointConstraint(ipv6, WfpIpProtocol.IcmpV6, remotePort: 58));
    }

    [TestMethod]
    public void InterfaceLuidRejectsZero()
    {
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
            new WfpInterfaceLuid(0));
    }
}
