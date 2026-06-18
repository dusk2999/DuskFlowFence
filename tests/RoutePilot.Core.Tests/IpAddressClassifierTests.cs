using RoutePilot.Core.Services;

namespace RoutePilot.Core.Tests;

[TestClass]
public sealed class IpAddressClassifierTests
{
    [TestMethod]
    [DataRow("127.0.0.1")]
    [DataRow("10.0.0.5")]
    [DataRow("172.16.0.1")]
    [DataRow("172.31.255.255")]
    [DataRow("192.168.43.1")]
    [DataRow("169.254.10.20")]
    [DataRow("224.0.0.0")]
    [DataRow("224.0.0.1")]
    public void IsUnsafeRouteTarget_ReturnsTrue_ForLocalOrPrivateAddresses(string ip)
    {
        Assert.IsTrue(IpAddressClassifier.IsUnsafeRouteTarget(ip));
    }

    [TestMethod]
    [DataRow("0.0.0.0")]
    [DataRow("0.255.255.255")]
    [DataRow("100.64.0.0")]
    [DataRow("100.64.0.1")]
    [DataRow("100.127.255.255")]
    [DataRow("198.18.0.0")]
    [DataRow("198.19.255.255")]
    public void IsUnsafeRouteTarget_ReturnsTrue_ForSpecialUseIpv4Addresses(string ip)
    {
        Assert.IsTrue(IpAddressClassifier.IsUnsafeRouteTarget(ip));
    }

    [TestMethod]
    [DataRow("1.1.1.1")]
    [DataRow("8.8.8.8")]
    [DataRow("93.184.216.34")]
    [DataRow("100.63.255.255")]
    [DataRow("100.128.0.0")]
    [DataRow("172.32.0.1")]
    [DataRow("198.17.255.255")]
    [DataRow("198.20.0.0")]
    [DataRow("198.51.100.20")]
    [DataRow("203.0.113.10")]
    [DataRow("223.255.255.255")]
    public void IsUnsafeRouteTarget_ReturnsFalse_ForPublicIpv4Addresses(string ip)
    {
        Assert.IsFalse(IpAddressClassifier.IsUnsafeRouteTarget(ip));
    }

    [TestMethod]
    public void IsUnsafeRouteTarget_ReturnsTrue_ForIpv6BecauseFirstVersionIsIpv4Only()
    {
        Assert.IsTrue(IpAddressClassifier.IsUnsafeRouteTarget("2606:4700:4700::1111"));
    }
}
