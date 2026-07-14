using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using DuskFlowFence.DirectRelay;
using DuskFlowFence.Network.Abstractions.Routing;
using DuskFlowFence.Network.Windows;

namespace DuskFlowFence.Tests.Integration.DirectRelay;

[TestClass]
public sealed class Socks5RelayServerTests
{
    private static readonly RelaySessionCredentialMaterial Credentials =
        RelaySessionCredentialMaterial.Generate();

    [TestMethod]
    public async Task TcpConnectRelaysBytesAfterRequiredRfc1929Authentication()
    {
        await using var echoServer = await TcpEchoServer.StartAsync().ConfigureAwait(false);
        var connector = new BoundSocketConnector(new FixedResolver(IPAddress.Loopback));
        await using var relay = CreateRelay(connector, connector);
        await relay.StartAsync().ConfigureAwait(false);

        using var client = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(client, ownsSocket: false);
        await AuthenticateAsync(stream).ConfigureAwait(false);
        await SendRequestAsync(stream, 0x01, IPAddress.Loopback, echoServer.Port).ConfigureAwait(false);
        Assert.AreEqual(0x00, (await ReadReplyAsync(stream).ConfigureAwait(false)).Reply);

        var payload = "dusk-flow-fence"u8.ToArray();
        await stream.WriteAsync(payload).ConfigureAwait(false);
        var received = new byte[payload.Length];
        await stream.ReadExactlyAsync(received).ConfigureAwait(false);
        CollectionAssert.AreEqual(payload, received);
    }

    [TestMethod]
    public async Task TcpConnectSupportsIpv6DestinationThroughIpv6Binding()
    {
        RequireIpv6LoopbackEgress();
        await using var echoServer = await TcpEchoServer.StartAsync(IPAddress.IPv6Loopback)
            .ConfigureAwait(false);
        var connector = new BoundSocketConnector(new FixedResolver(IPAddress.IPv6Loopback));
        await using var relay = CreateRelay(connector, connector);
        await relay.StartAsync().ConfigureAwait(false);
        using var client = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(client, ownsSocket: false);
        await AuthenticateAsync(stream).ConfigureAwait(false);

        await SendRequestAsync(stream, 0x01, IPAddress.IPv6Loopback, echoServer.Port)
            .ConfigureAwait(false);
        Assert.AreEqual(0x00, (await ReadReplyAsync(stream).ConfigureAwait(false)).Reply);
        var payload = "ipv6-tcp"u8.ToArray();
        await stream.WriteAsync(payload).ConfigureAwait(false);
        var received = new byte[payload.Length];
        await stream.ReadExactlyAsync(received).ConfigureAwait(false);
        CollectionAssert.AreEqual(payload, received);
    }

    [TestMethod]
    public async Task NoAuthenticationIsRejectedEvenWhenClientOffersIt()
    {
        var connector = new RejectingConnector();
        await using var relay = CreateRelay(connector, connector);
        await relay.StartAsync().ConfigureAwait(false);

        using var client = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(client, ownsSocket: false);
        await stream.WriteAsync(new byte[] { 0x05, 0x01, 0x00 }).ConfigureAwait(false);
        var response = new byte[2];
        await stream.ReadExactlyAsync(response).ConfigureAwait(false);

        CollectionAssert.AreEqual(new byte[] { 0x05, 0xff }, response);
        Assert.AreEqual(0, connector.CallCount);
    }

    [TestMethod]
    public async Task InvalidCredentialsFailBeforePolicyOrConnectorUse()
    {
        var connector = new RejectingConnector();
        await using var relay = CreateRelay(connector, connector);
        await relay.StartAsync().ConfigureAwait(false);

        using var client = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(client, ownsSocket: false);
        var wrong = RelaySessionCredentialMaterial.Generate();
        await AuthenticateCoreAsync(stream, wrong, expectSuccess: false).ConfigureAwait(false);
        Assert.AreEqual(0, connector.CallCount);
    }

    [TestMethod]
    public async Task BindCommandIsRejectedWithoutConnectorUse()
    {
        var connector = new RejectingConnector();
        await using var relay = CreateRelay(connector, connector);
        await relay.StartAsync().ConfigureAwait(false);
        using var client = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(client, ownsSocket: false);
        await AuthenticateAsync(stream).ConfigureAwait(false);

        await SendRequestAsync(stream, 0x02, IPAddress.Loopback, 53).ConfigureAwait(false);
        Assert.AreEqual(0x07, (await ReadReplyAsync(stream).ConfigureAwait(false)).Reply);
        Assert.AreEqual(0, connector.CallCount);
    }

    [TestMethod]
    public void GeneratedCredentialsAreStrongAndRedacted()
    {
        var first = RelaySessionCredentialMaterial.Generate();
        var second = RelaySessionCredentialMaterial.Generate();

        Assert.AreEqual(43, first.Username.Length);
        Assert.AreEqual(43, first.Password.Length);
        Assert.AreNotEqual(first.Username, second.Username);
        Assert.AreNotEqual(first.Password, second.Password);
        Assert.IsFalse(first.ToString().Contains(first.Username, StringComparison.Ordinal));
        Assert.IsFalse(first.ToString().Contains(first.Password, StringComparison.Ordinal));
        using var verifier = FixedRelayCredentialVerifier.FromTrustedChannel(
            first.Username,
            first.Password);
        Assert.IsFalse(verifier.ToString().Contains(first.Password, StringComparison.Ordinal));
    }

    [TestMethod]
    public async Task DomainResolutionUsesInjectedBrokerResolver()
    {
        await using var echoServer = await TcpEchoServer.StartAsync().ConfigureAwait(false);
        var resolver = new CapturingResolver(IPAddress.Loopback);
        var connector = new BoundSocketConnector(resolver);
        await using var relay = CreateRelay(connector, connector);
        await relay.StartAsync().ConfigureAwait(false);

        using var client = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(client, ownsSocket: false);
        await AuthenticateAsync(stream).ConfigureAwait(false);
        await SendDomainRequestAsync(stream, 0x01, "例子.测试", echoServer.Port).ConfigureAwait(false);
        Assert.AreEqual(0x00, (await ReadReplyAsync(stream).ConfigureAwait(false)).Reply);

        Assert.AreEqual(
            "xn--fsqu00a.xn--0zwm56d",
            await resolver.Host.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false));
    }

    [TestMethod]
    public async Task BrokerResolutionFailureDoesNotFallBackToSystemDns()
    {
        var resolver = new ThrowingResolver();
        var connector = new BoundSocketConnector(resolver);
        await using var relay = CreateRelay(connector, connector);
        await relay.StartAsync().ConfigureAwait(false);

        using var client = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(client, ownsSocket: false);
        await AuthenticateAsync(stream).ConfigureAwait(false);
        await SendDomainRequestAsync(stream, 0x01, "localhost", 443).ConfigureAwait(false);

        Assert.AreEqual(0x04, (await ReadReplyAsync(stream).ConfigureAwait(false)).Reply);
        Assert.AreEqual(1, resolver.CallCount);
    }

    [TestMethod]
    public async Task PostConnectBindingMismatchIsClosedAndReportedAsFailure()
    {
        await using var echoServer = await TcpEchoServer.StartAsync().ConfigureAwait(false);
        var verifier = new RejectingBindingVerifier();
        var connector = new BoundSocketConnector(
            new FixedResolver(IPAddress.Loopback),
            verifier);
        await using var relay = CreateRelay(connector, connector);
        await relay.StartAsync().ConfigureAwait(false);

        using var client = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(client, ownsSocket: false);
        await AuthenticateAsync(stream).ConfigureAwait(false);
        await SendRequestAsync(stream, 0x01, IPAddress.Loopback, echoServer.Port).ConfigureAwait(false);

        Assert.AreNotEqual(0x00, (await ReadReplyAsync(stream).ConfigureAwait(false)).Reply);
        Assert.AreEqual(1, verifier.CallCount);
    }

    [TestMethod]
    public async Task InterfaceIndexAndSourceAddressAreVerifiedOnRealLoopbackSocket()
    {
        var loopbackIndex = NetworkInterface.GetAllNetworkInterfaces()
            .Where(static item => item.NetworkInterfaceType == NetworkInterfaceType.Loopback)
            .Select(static item => item.GetIPProperties().GetIPv4Properties()?.Index)
            .First(static index => index.HasValue)!.Value;
        await using var echoServer = await TcpEchoServer.StartAsync().ConfigureAwait(false);
        var connector = new BoundSocketConnector(
            new FixedResolver(IPAddress.Loopback),
            new RouteAwareOutboundBindingVerifier(
                new RouteExitVerifier(new WindowsBestRouteResolver())));
        var policy = new RelayPolicySnapshot(
            1,
            true,
            new OutboundBinding(loopbackIndex, IPAddress.Loopback),
            null);
        await using var relay = CreateRelay(connector, connector, policy);
        await relay.StartAsync().ConfigureAwait(false);

        using var client = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(client, ownsSocket: false);
        await AuthenticateAsync(stream).ConfigureAwait(false);
        await SendRequestAsync(stream, 0x01, IPAddress.Loopback, echoServer.Port).ConfigureAwait(false);
        Assert.AreEqual(0x00, (await ReadReplyAsync(stream).ConfigureAwait(false)).Reply);
    }

    [TestMethod]
    public async Task UdpAssociateRelaysDatagramThroughExplicitlyBoundSocket()
    {
        await using var echoServer = await UdpEchoServer.StartAsync().ConfigureAwait(false);
        var connector = new BoundSocketConnector(new FixedResolver(IPAddress.Loopback));
        await using var relay = CreateRelay(connector, connector);
        await relay.StartAsync().ConfigureAwait(false);
        using var udpClient = CreateBoundUdpClient();
        using var control = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(control, ownsSocket: false);

        await AuthenticateAsync(stream).ConfigureAwait(false);
        var relayUdpEndPoint = await EstablishUdpAssociationAsync(
            stream,
            (IPEndPoint)udpClient.LocalEndPoint!).ConfigureAwait(false);
        var payload = "udp-through-mobile"u8.ToArray();
        var frame = BuildUdpFrame(echoServer.EndPoint, payload);
        await udpClient.SendToAsync(frame, relayUdpEndPoint).ConfigureAwait(false);
        var received = await ReceiveUdpAsync(udpClient, TimeSpan.FromSeconds(3)).ConfigureAwait(false);

        CollectionAssert.AreEqual(payload, ParseUdpPayload(received));
    }

    [TestMethod]
    public async Task UdpAssociateSupportsIpv6DestinationThroughIpv6Binding()
    {
        RequireIpv6LoopbackEgress();
        await using var echoServer = await UdpEchoServer.StartAsync(address: IPAddress.IPv6Loopback)
            .ConfigureAwait(false);
        var connector = new BoundSocketConnector(new FixedResolver(IPAddress.IPv6Loopback));
        await using var relay = CreateRelay(connector, connector);
        await relay.StartAsync().ConfigureAwait(false);
        using var udpClient = CreateBoundUdpClient();
        using var control = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(control, ownsSocket: false);
        await AuthenticateAsync(stream).ConfigureAwait(false);
        var relayUdpEndPoint = await EstablishUdpAssociationAsync(
            stream,
            (IPEndPoint)udpClient.LocalEndPoint!).ConfigureAwait(false);

        var payload = "ipv6-udp"u8.ToArray();
        await udpClient.SendToAsync(
            BuildUdpFrame(echoServer.EndPoint, payload),
            relayUdpEndPoint).ConfigureAwait(false);
        var received = await ReceiveUdpAsync(udpClient, TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        CollectionAssert.AreEqual(payload, ParseUdpPayload(received));
    }

    [TestMethod]
    public async Task UdpFlowDoesNotBlockWhenAnEarlierDatagramHasNoResponse()
    {
        await using var echoServer = await UdpEchoServer.StartAsync(dropCount: 1).ConfigureAwait(false);
        var connector = new BoundSocketConnector(new FixedResolver(IPAddress.Loopback));
        await using var relay = CreateRelay(connector, connector);
        await relay.StartAsync().ConfigureAwait(false);
        using var udpClient = CreateBoundUdpClient();
        using var control = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(control, ownsSocket: false);
        await AuthenticateAsync(stream).ConfigureAwait(false);
        var relayUdpEndPoint = await EstablishUdpAssociationAsync(
            stream,
            (IPEndPoint)udpClient.LocalEndPoint!).ConfigureAwait(false);

        await udpClient.SendToAsync(
            BuildUdpFrame(echoServer.EndPoint, "no-response"u8.ToArray()),
            relayUdpEndPoint).ConfigureAwait(false);
        await udpClient.SendToAsync(
            BuildUdpFrame(echoServer.EndPoint, "second-datagram"u8.ToArray()),
            relayUdpEndPoint).ConfigureAwait(false);
        var received = await ReceiveUdpAsync(udpClient, TimeSpan.FromSeconds(2)).ConfigureAwait(false);

        CollectionAssert.AreEqual("second-datagram"u8.ToArray(), ParseUdpPayload(received));
        Assert.AreEqual(2, echoServer.ReceivedCount);
    }

    [TestMethod]
    public async Task UdpFlowForwardsMultipleResponsesForOneDatagram()
    {
        await using var echoServer = await UdpEchoServer.StartAsync(responseCopies: 2).ConfigureAwait(false);
        var connector = new BoundSocketConnector(new FixedResolver(IPAddress.Loopback));
        await using var relay = CreateRelay(connector, connector);
        await relay.StartAsync().ConfigureAwait(false);
        using var udpClient = CreateBoundUdpClient();
        using var control = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(control, ownsSocket: false);
        await AuthenticateAsync(stream).ConfigureAwait(false);
        var relayUdpEndPoint = await EstablishUdpAssociationAsync(
            stream,
            (IPEndPoint)udpClient.LocalEndPoint!).ConfigureAwait(false);

        var payload = "burst"u8.ToArray();
        await udpClient.SendToAsync(
            BuildUdpFrame(echoServer.EndPoint, payload),
            relayUdpEndPoint).ConfigureAwait(false);
        var first = await ReceiveUdpAsync(udpClient, TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        var second = await ReceiveUdpAsync(udpClient, TimeSpan.FromSeconds(2)).ConfigureAwait(false);

        CollectionAssert.AreEqual(payload, ParseUdpPayload(first));
        CollectionAssert.AreEqual(payload, ParseUdpPayload(second));
    }

    [TestMethod]
    public async Task UdpFlowCountAndIdleLimitsAreEnforced()
    {
        await using var firstServer = await UdpEchoServer.StartAsync().ConfigureAwait(false);
        await using var secondServer = await UdpEchoServer.StartAsync().ConfigureAwait(false);
        var connector = new BoundSocketConnector(new FixedResolver(IPAddress.Loopback));
        var options = new RelayServerOptions(
            8,
            8,
            4096,
            TimeSpan.FromSeconds(2),
            TimeSpan.FromSeconds(2),
            TimeSpan.FromSeconds(1),
            maximumUdpFlowsPerSession: 1,
            udpFlowIdleTimeout: TimeSpan.FromMilliseconds(150));
        await using var relay = CreateRelay(connector, connector, options: options);
        await relay.StartAsync().ConfigureAwait(false);
        using var udpClient = CreateBoundUdpClient();
        using var control = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(control, ownsSocket: false);
        await AuthenticateAsync(stream).ConfigureAwait(false);
        var relayUdpEndPoint = await EstablishUdpAssociationAsync(
            stream,
            (IPEndPoint)udpClient.LocalEndPoint!).ConfigureAwait(false);

        await udpClient.SendToAsync(
            BuildUdpFrame(firstServer.EndPoint, "first"u8.ToArray()),
            relayUdpEndPoint).ConfigureAwait(false);
        _ = await ReceiveUdpAsync(udpClient, TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        await udpClient.SendToAsync(
            BuildUdpFrame(secondServer.EndPoint, "limited"u8.ToArray()),
            relayUdpEndPoint).ConfigureAwait(false);
        await AssertNoUdpResponseAsync(udpClient, TimeSpan.FromMilliseconds(100)).ConfigureAwait(false);
        Assert.AreEqual(0, secondServer.ReceivedCount);

        await Task.Delay(500).ConfigureAwait(false);
        await udpClient.SendToAsync(
            BuildUdpFrame(secondServer.EndPoint, "after-idle"u8.ToArray()),
            relayUdpEndPoint).ConfigureAwait(false);
        var received = await ReceiveUdpAsync(udpClient, TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        CollectionAssert.AreEqual("after-idle"u8.ToArray(), ParseUdpPayload(received));
    }

    [TestMethod]
    public async Task UdpAssociationRejectsDatagramsFromWrongClientPort()
    {
        await using var echoServer = await UdpEchoServer.StartAsync().ConfigureAwait(false);
        var connector = new BoundSocketConnector(new FixedResolver(IPAddress.Loopback));
        await using var relay = CreateRelay(connector, connector);
        await relay.StartAsync().ConfigureAwait(false);
        using var expectedClient = CreateBoundUdpClient();
        using var wrongClient = CreateBoundUdpClient();
        using var control = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(control, ownsSocket: false);

        await AuthenticateAsync(stream).ConfigureAwait(false);
        var relayUdpEndPoint = await EstablishUdpAssociationAsync(
            stream,
            (IPEndPoint)expectedClient.LocalEndPoint!).ConfigureAwait(false);
        var frame = BuildUdpFrame(echoServer.EndPoint, "blocked"u8.ToArray());
        await wrongClient.SendToAsync(frame, relayUdpEndPoint).ConfigureAwait(false);
        await AssertNoUdpResponseAsync(wrongClient, TimeSpan.FromMilliseconds(250)).ConfigureAwait(false);
        Assert.AreEqual(0, echoServer.ReceivedCount);

        var allowed = BuildUdpFrame(echoServer.EndPoint, "allowed"u8.ToArray());
        await expectedClient.SendToAsync(allowed, relayUdpEndPoint).ConfigureAwait(false);
        var received = await ReceiveUdpAsync(expectedClient, TimeSpan.FromSeconds(3)).ConfigureAwait(false);
        CollectionAssert.AreEqual("allowed"u8.ToArray(), ParseUdpPayload(received));
    }

    [TestMethod]
    public async Task FragmentedAndOversizedUdpDatagramsAreDropped()
    {
        await using var echoServer = await UdpEchoServer.StartAsync().ConfigureAwait(false);
        var connector = new BoundSocketConnector(new FixedResolver(IPAddress.Loopback));
        var options = new RelayServerOptions(
            8,
            8,
            512,
            TimeSpan.FromSeconds(2),
            TimeSpan.FromSeconds(2),
            TimeSpan.FromSeconds(1));
        await using var relay = CreateRelay(connector, connector, options: options);
        await relay.StartAsync().ConfigureAwait(false);
        using var udpClient = CreateBoundUdpClient();
        using var control = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(control, ownsSocket: false);
        await AuthenticateAsync(stream).ConfigureAwait(false);
        var relayUdpEndPoint = await EstablishUdpAssociationAsync(
            stream,
            (IPEndPoint)udpClient.LocalEndPoint!).ConfigureAwait(false);

        var fragmented = BuildUdpFrame(echoServer.EndPoint, "fragment"u8.ToArray());
        fragmented[2] = 1;
        await udpClient.SendToAsync(fragmented, relayUdpEndPoint).ConfigureAwait(false);
        await udpClient.SendToAsync(new byte[1024], relayUdpEndPoint).ConfigureAwait(false);
        await AssertNoUdpResponseAsync(udpClient, TimeSpan.FromMilliseconds(300)).ConfigureAwait(false);
        Assert.AreEqual(0, echoServer.ReceivedCount);
    }

    [TestMethod]
    public async Task ClosingUdpControlConnectionCleansAssociation()
    {
        await using var echoServer = await UdpEchoServer.StartAsync().ConfigureAwait(false);
        var connector = new BoundSocketConnector(new FixedResolver(IPAddress.Loopback));
        await using var relay = CreateRelay(connector, connector);
        await relay.StartAsync().ConfigureAwait(false);
        using var udpClient = CreateBoundUdpClient();
        using var control = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(control, ownsSocket: false);
        await AuthenticateAsync(stream).ConfigureAwait(false);
        var relayUdpEndPoint = await EstablishUdpAssociationAsync(
            stream,
            (IPEndPoint)udpClient.LocalEndPoint!).ConfigureAwait(false);

        control.Shutdown(SocketShutdown.Both);
        control.Dispose();
        await Task.Delay(100).ConfigureAwait(false);
        await udpClient.SendToAsync(
            BuildUdpFrame(echoServer.EndPoint, "after-close"u8.ToArray()),
            relayUdpEndPoint).ConfigureAwait(false);
        await AssertNoUdpResponseAsync(udpClient, TimeSpan.FromMilliseconds(350)).ConfigureAwait(false);
    }

    [TestMethod]
    public async Task NewPolicyGenerationTerminatesEstablishedTcpSession()
    {
        await using var echoServer = await TcpEchoServer.StartAsync().ConfigureAwait(false);
        var connector = new BoundSocketConnector(new FixedResolver(IPAddress.Loopback));
        await using var relay = CreateRelay(connector, connector);
        await relay.StartAsync().ConfigureAwait(false);
        using var client = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(client, ownsSocket: false);
        await AuthenticateAsync(stream).ConfigureAwait(false);
        await SendRequestAsync(stream, 0x01, IPAddress.Loopback, echoServer.Port).ConfigureAwait(false);
        Assert.AreEqual(0x00, (await ReadReplyAsync(stream).ConfigureAwait(false)).Reply);

        Assert.IsTrue(relay.Policy.TryApply(RelayPolicySnapshot.Disabled(2)));
        await AssertSocketClosesAsync(client, TimeSpan.FromSeconds(2)).ConfigureAwait(false);
    }

    [TestMethod]
    public async Task InterfaceSwitchTerminatesOldUdpAssociation()
    {
        await using var echoServer = await UdpEchoServer.StartAsync().ConfigureAwait(false);
        var connector = new BoundSocketConnector(new FixedResolver(IPAddress.Loopback));
        await using var relay = CreateRelay(connector, connector);
        await relay.StartAsync().ConfigureAwait(false);
        using var udpClient = CreateBoundUdpClient();
        using var control = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(control, ownsSocket: false);
        await AuthenticateAsync(stream).ConfigureAwait(false);
        var relayUdpEndPoint = await EstablishUdpAssociationAsync(
            stream,
            (IPEndPoint)udpClient.LocalEndPoint!).ConfigureAwait(false);

        var switched = new RelayPolicySnapshot(
            2,
            true,
            new OutboundBinding(null, IPAddress.Loopback),
            new OutboundBinding(null, IPAddress.IPv6Loopback));
        Assert.IsTrue(relay.Policy.TryApply(switched));
        await udpClient.SendToAsync(
            BuildUdpFrame(echoServer.EndPoint, "stale-session"u8.ToArray()),
            relayUdpEndPoint).ConfigureAwait(false);
        await AssertNoUdpResponseAsync(udpClient, TimeSpan.FromMilliseconds(350)).ConfigureAwait(false);
    }

    [TestMethod]
    public void PolicyManagerRejectsRollbackAndSameGenerationConflict()
    {
        using var manager = new RelayPolicyManager(CreatePolicy(10));
        Assert.IsFalse(manager.TryApply(CreatePolicy(9)));
        Assert.IsFalse(manager.TryApply(RelayPolicySnapshot.Disabled(10)));
        Assert.IsTrue(manager.TryApply(RelayPolicySnapshot.Disabled(11)));
        Assert.IsNull(manager.Acquire());
    }

    [TestMethod]
    public void CampusInternalIpv4UsesDedicatedBindingWhilePublicIpv4UsesDefault()
    {
        var publicBinding = new OutboundBinding(20, IPAddress.Parse("192.0.2.20"));
        var campusBinding = new OutboundBinding(10, IPAddress.Parse("198.51.100.10"));
        var policy = new RelayPolicySnapshot(
            4,
            enabled: true,
            publicBinding,
            ipv6Binding: null,
            campusBinding,
            [
                RelayIpv4Prefix.Parse("172.16.0.0/12"),
                RelayIpv4Prefix.Parse("10.20.30.40/32"),
            ]);

        Assert.AreSame(
            campusBinding,
            policy.GetBinding(AddressFamily.InterNetwork, IPAddress.Parse("172.16.206.150")));
        Assert.AreSame(
            campusBinding,
            policy.GetBinding(AddressFamily.InterNetwork, IPAddress.Parse("10.20.30.40")));
        Assert.AreSame(
            publicBinding,
            policy.GetBinding(AddressFamily.InterNetwork, IPAddress.Parse("8.8.8.8")));
    }

    [TestMethod]
    public async Task SessionIdleLimitClosesInactiveConnection()
    {
        await using var echoServer = await TcpEchoServer.StartAsync().ConfigureAwait(false);
        var connector = new BoundSocketConnector(new FixedResolver(IPAddress.Loopback));
        var options = new RelayServerOptions(
            8,
            8,
            4096,
            TimeSpan.FromSeconds(2),
            TimeSpan.FromMilliseconds(150),
            TimeSpan.FromSeconds(1));
        await using var relay = CreateRelay(connector, connector, options: options);
        await relay.StartAsync().ConfigureAwait(false);
        using var client = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var stream = new NetworkStream(client, ownsSocket: false);
        await AuthenticateAsync(stream).ConfigureAwait(false);
        await SendRequestAsync(stream, 0x01, IPAddress.Loopback, echoServer.Port).ConfigureAwait(false);
        Assert.AreEqual(0x00, (await ReadReplyAsync(stream).ConfigureAwait(false)).Reply);

        await AssertSocketClosesAsync(client, TimeSpan.FromSeconds(2)).ConfigureAwait(false);
    }

    [TestMethod]
    public async Task ConcurrentSessionLimitRejectsExcessClientAndRecoversSlot()
    {
        var connector = new RejectingConnector();
        var options = new RelayServerOptions(
            1,
            1,
            4096,
            TimeSpan.FromSeconds(2),
            TimeSpan.FromSeconds(2),
            TimeSpan.FromSeconds(1));
        await using var relay = CreateRelay(connector, connector, options: options);
        await relay.StartAsync().ConfigureAwait(false);
        using var occupyingClient = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        await Task.Delay(50).ConfigureAwait(false);
        using var excessClient = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);

        await AssertSocketClosesAsync(excessClient, TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        occupyingClient.Dispose();
        await Task.Delay(50).ConfigureAwait(false);
        using var recoveredClient = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);
        using var recoveredStream = new NetworkStream(recoveredClient, ownsSocket: false);
        await AuthenticateAsync(recoveredStream).ConfigureAwait(false);
    }

    [TestMethod]
    public void ListenerAcceptsOnlyLoopbackEndpoints()
    {
        var connector = new RejectingConnector();
        using var verifier = FixedRelayCredentialVerifier.FromTrustedChannel(
            Credentials.Username,
            Credentials.Password);
        using var policy = new RelayPolicyManager(CreatePolicy());

        Assert.ThrowsExactly<ArgumentException>(() =>
            new Socks5RelayServer(
                new IPEndPoint(IPAddress.Any, 0),
                connector,
                connector,
                policy,
                verifier));
    }

    [TestMethod]
    public async Task CancellationClosesIncompleteAuthenticatedOrUnauthenticatedSessions()
    {
        using var cancellation = new CancellationTokenSource();
        var connector = new RejectingConnector();
        await using var relay = CreateRelay(connector, connector);
        await relay.Server.StartAsync(cancellation.Token).ConfigureAwait(false);
        using var client = await ConnectToRelayAsync(relay.Server).ConfigureAwait(false);

        cancellation.Cancel();
        await relay.Server.Completion.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
        await AssertSocketClosesAsync(client, TimeSpan.FromSeconds(2)).ConfigureAwait(false);
    }

    private static RelayHarness CreateRelay(
        IOutboundConnector connector,
        IOutboundDatagramConnector datagramConnector,
        RelayPolicySnapshot? policy = null,
        RelayServerOptions? options = null)
    {
        var verifier = FixedRelayCredentialVerifier.FromTrustedChannel(
            Credentials.Username,
            Credentials.Password);
        var policyManager = new RelayPolicyManager(policy ?? CreatePolicy());
        var server = new Socks5RelayServer(
            new IPEndPoint(IPAddress.Loopback, 0),
            connector,
            datagramConnector,
            policyManager,
            verifier,
            options);
        return new RelayHarness(server, policyManager, verifier);
    }

    private static RelayPolicySnapshot CreatePolicy(long generation = 1) => new(
        generation,
        true,
        new OutboundBinding(null, IPAddress.Loopback),
        new OutboundBinding(null, IPAddress.IPv6Loopback));

    private static Socket CreateBoundUdpClient()
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)
        {
            ExclusiveAddressUse = true,
        };
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return socket;
    }

    private static void RequireIpv6LoopbackEgress()
    {
        var listener = new TcpListener(IPAddress.IPv6Loopback, 0);
        listener.Start();
        try
        {
            using var socket = new Socket(
                AddressFamily.InterNetworkV6,
                SocketType.Stream,
                ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
            try
            {
                socket.Connect(listener.LocalEndpoint);
            }
            catch (SocketException exception) when (exception.SocketErrorCode == SocketError.AccessDenied)
            {
                Assert.Inconclusive(
                    "This Windows host currently blocks IPv6 loopback egress with WSAEACCES; "
                    + "the IPv6 integration path cannot be exercised on this machine.");
            }
        }
        finally
        {
            listener.Stop();
        }
    }

    private static async Task<Socket> ConnectToRelayAsync(Socks5RelayServer relay)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(relay.ListenEndPoint).ConfigureAwait(false);
        return socket;
    }

    private static Task AuthenticateAsync(Stream stream) => AuthenticateCoreAsync(stream, Credentials, true);

    private static async Task AuthenticateCoreAsync(
        Stream stream,
        RelaySessionCredentialMaterial credentials,
        bool expectSuccess)
    {
        await stream.WriteAsync(new byte[] { 0x05, 0x02, 0x00, 0x02 }).ConfigureAwait(false);
        var method = new byte[2];
        await stream.ReadExactlyAsync(method).ConfigureAwait(false);
        CollectionAssert.AreEqual(new byte[] { 0x05, 0x02 }, method);

        var username = Encoding.ASCII.GetBytes(credentials.Username);
        var password = Encoding.ASCII.GetBytes(credentials.Password);
        var request = new byte[3 + username.Length + password.Length];
        request[0] = 0x01;
        request[1] = checked((byte)username.Length);
        username.CopyTo(request, 2);
        request[2 + username.Length] = checked((byte)password.Length);
        password.CopyTo(request, 3 + username.Length);
        await stream.WriteAsync(request).ConfigureAwait(false);
        var response = new byte[2];
        await stream.ReadExactlyAsync(response).ConfigureAwait(false);
        Assert.AreEqual(0x01, response[0]);
        Assert.AreEqual(expectSuccess ? 0x00 : 0x01, response[1]);
    }

    private static async Task<IPEndPoint> EstablishUdpAssociationAsync(
        Stream stream,
        IPEndPoint clientUdpEndPoint)
    {
        await SendRequestAsync(stream, 0x03, clientUdpEndPoint.Address, clientUdpEndPoint.Port)
            .ConfigureAwait(false);
        var reply = await ReadReplyAsync(stream).ConfigureAwait(false);
        Assert.AreEqual(0x00, reply.Reply);
        return reply.EndPoint;
    }

    private static async Task SendRequestAsync(Stream stream, byte command, IPAddress address, int port)
    {
        var addressBytes = address.GetAddressBytes();
        var request = new byte[4 + addressBytes.Length + 2];
        request[0] = 0x05;
        request[1] = command;
        request[3] = address.AddressFamily == AddressFamily.InterNetwork ? (byte)0x01 : (byte)0x04;
        addressBytes.CopyTo(request, 4);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(4 + addressBytes.Length), checked((ushort)port));
        await stream.WriteAsync(request).ConfigureAwait(false);
    }

    private static async Task SendDomainRequestAsync(Stream stream, byte command, string host, int port)
    {
        var hostBytes = Encoding.UTF8.GetBytes(host);
        var request = new byte[5 + hostBytes.Length + 2];
        request[0] = 0x05;
        request[1] = command;
        request[3] = 0x03;
        request[4] = checked((byte)hostBytes.Length);
        hostBytes.CopyTo(request, 5);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(5 + hostBytes.Length), checked((ushort)port));
        await stream.WriteAsync(request).ConfigureAwait(false);
    }

    private static async Task<SocksReply> ReadReplyAsync(Stream stream)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header).ConfigureAwait(false);
        Assert.AreEqual(0x05, header[0]);
        Assert.AreEqual(0x00, header[2]);
        var addressLength = header[3] switch
        {
            0x01 => 4,
            0x04 => 16,
            _ => throw new AssertFailedException($"Unexpected SOCKS5 reply address type {header[3]}"),
        };
        var remainder = new byte[addressLength + 2];
        await stream.ReadExactlyAsync(remainder).ConfigureAwait(false);
        var address = new IPAddress(remainder.AsSpan(0, addressLength));
        var port = BinaryPrimitives.ReadUInt16BigEndian(remainder.AsSpan(addressLength));
        return new SocksReply(header[1], new IPEndPoint(address, port));
    }

    private static byte[] BuildUdpFrame(IPEndPoint destination, byte[] payload)
    {
        var address = destination.Address.GetAddressBytes();
        var frame = new byte[4 + address.Length + 2 + payload.Length];
        frame[3] = destination.AddressFamily == AddressFamily.InterNetwork ? (byte)0x01 : (byte)0x04;
        address.CopyTo(frame, 4);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(4 + address.Length), checked((ushort)destination.Port));
        payload.CopyTo(frame, 4 + address.Length + 2);
        return frame;
    }

    private static byte[] ParseUdpPayload(byte[] frame)
    {
        Assert.AreEqual(0, frame[0]);
        Assert.AreEqual(0, frame[1]);
        Assert.AreEqual(0, frame[2]);
        var addressLength = frame[3] switch
        {
            0x01 => 4,
            0x04 => 16,
            _ => throw new AssertFailedException("Unexpected SOCKS5 UDP response address type."),
        };
        return frame.AsSpan(4 + addressLength + 2).ToArray();
    }

    private static async Task<byte[]> ReceiveUdpAsync(Socket socket, TimeSpan timeout)
    {
        var buffer = new byte[65_507];
        using var cancellation = new CancellationTokenSource(timeout);
        try
        {
            var received = await socket.ReceiveAsync(
                buffer,
                SocketFlags.None,
                cancellation.Token).ConfigureAwait(false);
            return buffer.AsSpan(0, received).ToArray();
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            throw new TimeoutException("The UDP receive operation timed out.");
        }
    }

    private static async Task AssertNoUdpResponseAsync(Socket socket, TimeSpan timeout)
    {
        try
        {
            _ = await ReceiveUdpAsync(socket, timeout).ConfigureAwait(false);
            Assert.Fail("An unauthorized or blocked UDP datagram produced a response.");
        }
        catch (TimeoutException)
        {
        }
        catch (SocketException)
        {
            // Windows can surface an ICMP port-unreachable reset after the relay socket closes.
        }
    }

    private static async Task AssertSocketClosesAsync(Socket socket, TimeSpan timeout)
    {
        var buffer = new byte[1];
        try
        {
            var received = await socket.ReceiveAsync(buffer).WaitAsync(timeout).ConfigureAwait(false);
            Assert.AreEqual(0, received);
        }
        catch (SocketException)
        {
            // A reset is also a prompt, fail-closed termination.
        }
    }

    private sealed record SocksReply(byte Reply, IPEndPoint EndPoint);

    private sealed class RelayHarness : IAsyncDisposable
    {
        private readonly FixedRelayCredentialVerifier _verifier;

        public RelayHarness(
            Socks5RelayServer server,
            RelayPolicyManager policy,
            FixedRelayCredentialVerifier verifier)
        {
            Server = server;
            Policy = policy;
            _verifier = verifier;
        }

        public Socks5RelayServer Server { get; }

        public RelayPolicyManager Policy { get; }

        public Task StartAsync() => Server.StartAsync();

        public async ValueTask DisposeAsync()
        {
            await Server.DisposeAsync().ConfigureAwait(false);
            Policy.Dispose();
            _verifier.Dispose();
        }
    }

    private sealed class FixedResolver : IHostResolver
    {
        private readonly IPAddress[] _addresses;

        public FixedResolver(params IPAddress[] addresses)
        {
            _addresses = addresses;
        }

        public ValueTask<IReadOnlyList<IPAddress>> ResolveAsync(
            string host,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult<IReadOnlyList<IPAddress>>(_addresses);
        }
    }

    private sealed class CapturingResolver : IHostResolver
    {
        private readonly IPAddress[] _addresses;
        private readonly TaskCompletionSource<string> _host =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public CapturingResolver(params IPAddress[] addresses)
        {
            _addresses = addresses;
        }

        public Task<string> Host => _host.Task;

        public ValueTask<IReadOnlyList<IPAddress>> ResolveAsync(
            string host,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            _host.TrySetResult(host);
            return ValueTask.FromResult<IReadOnlyList<IPAddress>>(_addresses);
        }
    }

    private sealed class ThrowingResolver : IHostResolver
    {
        public int CallCount { get; private set; }

        public ValueTask<IReadOnlyList<IPAddress>> ResolveAsync(
            string host,
            CancellationToken cancellationToken)
        {
            CallCount++;
            throw new SocketException((int)SocketError.HostNotFound);
        }
    }

    private sealed class RejectingBindingVerifier : IOutboundBindingVerifier
    {
        public int CallCount { get; private set; }

        public void Verify(Socket socket, OutboundBinding binding)
        {
            CallCount++;
            throw new OutboundBindingException("Synthetic route verification failure.");
        }
    }

    private sealed class RejectingConnector : IOutboundConnector, IOutboundDatagramConnector
    {
        public int CallCount { get; private set; }

        public ValueTask<Socket> ConnectAsync(
            SocksDestination destination,
            RelayPolicySnapshot policy,
            CancellationToken cancellationToken)
        {
            CallCount++;
            throw new AssertFailedException("The connector must not be called for this test.");
        }

        public ValueTask<Socket> ConnectDatagramAsync(
            SocksDestination destination,
            RelayPolicySnapshot policy,
            CancellationToken cancellationToken)
        {
            CallCount++;
            throw new AssertFailedException("The datagram connector must not be called for this test.");
        }
    }

    private sealed class TcpEchoServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cancellation = new();
        private readonly Task _acceptLoop;

        private TcpEchoServer(TcpListener listener)
        {
            _listener = listener;
            _acceptLoop = AcceptLoopAsync(_cancellation.Token);
        }

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public static Task<TcpEchoServer> StartAsync(IPAddress? address = null)
        {
            var listener = new TcpListener(address ?? IPAddress.Loopback, 0);
            listener.Start();
            return Task.FromResult(new TcpEchoServer(listener));
        }

        public async ValueTask DisposeAsync()
        {
            _cancellation.Cancel();
            _listener.Stop();
            await _acceptLoop.ConfigureAwait(false);
            _cancellation.Dispose();
        }

        private async Task AcceptLoopAsync(CancellationToken cancellationToken)
        {
            try
            {
                while (!cancellationToken.IsCancellationRequested)
                {
                    var socket = await _listener.AcceptSocketAsync(cancellationToken).ConfigureAwait(false);
                    _ = EchoAsync(socket, cancellationToken);
                }
            }
            catch (Exception exception) when (
                cancellationToken.IsCancellationRequested
                && exception is OperationCanceledException or SocketException or ObjectDisposedException)
            {
            }
        }

        private static async Task EchoAsync(Socket socket, CancellationToken cancellationToken)
        {
            using (socket)
            using (var stream = new NetworkStream(socket, ownsSocket: false))
            {
                var buffer = new byte[4096];
                try
                {
                    while (true)
                    {
                        var read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                        if (read == 0)
                        {
                            return;
                        }

                        await stream.WriteAsync(buffer.AsMemory(0, read), cancellationToken)
                            .ConfigureAwait(false);
                    }
                }
                catch (Exception exception) when (
                    cancellationToken.IsCancellationRequested
                    && exception is OperationCanceledException or IOException or ObjectDisposedException)
                {
                }
            }
        }
    }

    private sealed class UdpEchoServer : IAsyncDisposable
    {
        private readonly Socket _socket;
        private readonly CancellationTokenSource _cancellation = new();
        private readonly Task _loop;
        private readonly int _dropCount;
        private readonly int _responseCopies;
        private int _receivedCount;

        private UdpEchoServer(Socket socket, int dropCount, int responseCopies)
        {
            _socket = socket;
            _dropCount = dropCount;
            _responseCopies = responseCopies;
            _loop = RunAsync(_cancellation.Token);
        }

        public IPEndPoint EndPoint => (IPEndPoint)_socket.LocalEndPoint!;

        public int ReceivedCount => Volatile.Read(ref _receivedCount);

        public static Task<UdpEchoServer> StartAsync(
            int dropCount = 0,
            int responseCopies = 1,
            IPAddress? address = null)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(dropCount);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(responseCopies);
            var listenAddress = address ?? IPAddress.Loopback;
            var socket = new Socket(listenAddress.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            socket.Bind(new IPEndPoint(listenAddress, 0));
            return Task.FromResult(new UdpEchoServer(socket, dropCount, responseCopies));
        }

        public async ValueTask DisposeAsync()
        {
            _cancellation.Cancel();
            _socket.Dispose();
            await _loop.ConfigureAwait(false);
            _cancellation.Dispose();
        }

        private async Task RunAsync(CancellationToken cancellationToken)
        {
            var buffer = new byte[65_507];
            try
            {
                while (!cancellationToken.IsCancellationRequested)
                {
                    var remote = (EndPoint)new IPEndPoint(
                        _socket.AddressFamily == AddressFamily.InterNetwork
                            ? IPAddress.Any
                            : IPAddress.IPv6Any,
                        0);
                    var received = await _socket.ReceiveFromAsync(
                        buffer,
                        SocketFlags.None,
                        remote,
                        cancellationToken).ConfigureAwait(false);
                    var count = Interlocked.Increment(ref _receivedCount);
                    if (count <= _dropCount)
                    {
                        continue;
                    }

                    for (var index = 0; index < _responseCopies; index++)
                    {
                        await _socket.SendToAsync(
                            buffer.AsMemory(0, received.ReceivedBytes),
                            SocketFlags.None,
                            received.RemoteEndPoint,
                            cancellationToken).ConfigureAwait(false);
                    }
                }
            }
            catch (Exception exception) when (
                cancellationToken.IsCancellationRequested
                && exception is OperationCanceledException or SocketException or ObjectDisposedException)
            {
            }
        }
    }
}
