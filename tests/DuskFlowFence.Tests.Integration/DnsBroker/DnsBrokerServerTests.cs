using System.Net;
using DuskFlowFence.DnsBroker;

namespace DuskFlowFence.Tests.Integration.DnsBroker;

[TestClass]
public sealed class DnsBrokerServerTests
{
    [TestMethod]
    public async Task LoopbackServerAnswersUdpAndTcpOnSamePort()
    {
        using var engine = new DnsBrokerEngine(
            DnsTestSupport.CreatePolicy(),
            new StubCampusTransport(),
            new StubExternalTransport());
        await using var server = new DnsBrokerServer(
            engine,
            new DnsBrokerServerOptions(IPAddress.Loopback, IPAddress.IPv6Loopback, 0));
        await server.StartAsync();

        var udpQuery = DnsTestSupport.CreateQuery("udp.example.test", 0x1001);
        var tcpQuery = DnsTestSupport.CreateQuery("tcp.example.test", 0x1002);
        var udpResponse = await DnsTestSupport.QueryUdpAsync(server.ListenPort, udpQuery);
        var tcpResponse = await DnsTestSupport.QueryTcpAsync(server.ListenPort, tcpQuery);

        Assert.AreEqual((ushort)DnsResponseCode.NoError, DnsProtocol.ReadResponseCode(udpResponse));
        Assert.AreEqual((ushort)DnsResponseCode.NoError, DnsProtocol.ReadResponseCode(tcpResponse));
        Assert.IsTrue(server.ListenEndpoints.All(static endpoint => IPAddress.IsLoopback(endpoint.Address)));
        await server.StopAsync();
    }

    [TestMethod]
    public void NonLoopbackListenAddressesAreRejected()
    {
        Assert.ThrowsExactly<ArgumentException>(() =>
            new DnsBrokerServerOptions(IPAddress.Any, IPAddress.IPv6Loopback, 53));
        Assert.ThrowsExactly<ArgumentException>(() =>
            new DnsBrokerServerOptions(IPAddress.Loopback, IPAddress.IPv6Any, 53));
    }
}
