using RoutePilot.Core.Services;

namespace RoutePilot.Core.Tests;

[TestClass]
public sealed class NodeAddressResolverTests
{
    [TestMethod]
    public async Task ResolveAsync_ReturnsLiteralIpv4WithoutDnsLookup()
    {
        var resolver = new SystemNodeAddressResolver();

        var ips = await resolver.ResolveAsync("1.1.1.1", CancellationToken.None);

        CollectionAssert.AreEqual(new[] { "1.1.1.1" }, ips.ToArray());
    }

    [TestMethod]
    public async Task ResolveAsync_IgnoresIpv6Literal()
    {
        var resolver = new SystemNodeAddressResolver();

        var ips = await resolver.ResolveAsync("2606:4700:4700::1111", CancellationToken.None);

        Assert.HasCount(0, ips);
    }
}
