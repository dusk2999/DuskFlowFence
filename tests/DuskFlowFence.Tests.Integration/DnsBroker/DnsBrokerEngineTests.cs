using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using DuskFlowFence.DnsBroker;

namespace DuskFlowFence.Tests.Integration.DnsBroker;

[TestClass]
public sealed class DnsBrokerEngineTests
{
    [TestMethod]
    public void InternalSuffixMatchingUsesDnsLabelBoundaries()
    {
        var policy = DnsTestSupport.CreatePolicy();

        Assert.AreEqual(DnsQueryClassification.CampusInternal, policy.Classify("login.campus.test"));
        Assert.AreEqual(DnsQueryClassification.CampusInternal, policy.Classify("host.dhcp.campus.test"));
        Assert.AreEqual(DnsQueryClassification.CampusInternal, policy.Classify("a.internal.test"));
        Assert.AreEqual(DnsQueryClassification.External, policy.Classify("fakeinternal.test"));
        Assert.AreEqual(DnsQueryClassification.External, policy.Classify("login.campus.test.example"));
    }

    [TestMethod]
    public async Task ExternalQueryWithoutPermittedEgressReturnsServFail()
    {
        using var engine = new DnsBrokerEngine(
            DnsTestSupport.CreatePolicy(externalRoute: ExternalDnsRoute.Disabled),
            new StubCampusTransport(),
            new StubExternalTransport());
        var query = DnsTestSupport.CreateQuery("www.example.test");

        var result = await engine.ResolveAsync(query, 4096);

        Assert.AreEqual((ushort)DnsResponseCode.ServerFailure, DnsProtocol.ReadResponseCode(result.Response));
        Assert.AreEqual(DnsQueryClassification.External, result.Classification);
    }

    [TestMethod]
    public async Task ExternalQueryUsesInjectedDohTransportWithMobileRoute()
    {
        ExternalDnsRoute? observedRoute = null;
        var external = new StubExternalTransport((query, route, _) =>
        {
            observedRoute = route;
            return ValueTask.FromResult(DnsTestSupport.CreateAddressResponse(query));
        });
        using var engine = new DnsBrokerEngine(
            DnsTestSupport.CreatePolicy(),
            new StubCampusTransport(),
            external);

        var result = await engine.ResolveAsync(DnsTestSupport.CreateQuery("www.example.test"), 4096);

        Assert.AreEqual((ushort)DnsResponseCode.NoError, DnsProtocol.ReadResponseCode(result.Response));
        Assert.IsNotNull(observedRoute);
        Assert.AreEqual(ExternalDnsEgress.Mobile, observedRoute.Egress);
        Assert.AreEqual(IPAddress.Loopback, observedRoute.Binding!.SourceAddress);
        Assert.AreEqual("resolver.test", observedRoute.Endpoint!.TlsHostName);
        Assert.AreEqual(1, external.QueryCount);
    }

    [TestMethod]
    public async Task CampusBindingFailureReturnsServFailWithoutExternalFallback()
    {
        var external = new StubExternalTransport();
        using var engine = new DnsBrokerEngine(
            DnsTestSupport.CreatePolicy(
                campusRoute: DnsTestSupport.CreateCampusRoute(),
                externalRoute: ExternalDnsRoute.Disabled),
            new CampusDnsTransport(new ThrowingBoundSocketFactory()),
            external);

        var result = await engine.ResolveAsync(DnsTestSupport.CreateQuery("host.internal.test"), 4096);

        Assert.AreEqual((ushort)DnsResponseCode.ServerFailure, DnsProtocol.ReadResponseCode(result.Response));
        Assert.AreEqual(0, external.QueryCount, "Internal DNS must never fall back to external DoH.");
    }

    [TestMethod]
    public async Task MobileLossBlocksInternalAaaaAnswersBeforeCampusLookup()
    {
        var campusQueries = 0;
        var campus = new StubCampusTransport((query, _, _) =>
        {
            Interlocked.Increment(ref campusQueries);
            return ValueTask.FromResult(DnsTestSupport.CreateAddressResponse(query));
        });
        using var engine = new DnsBrokerEngine(
            DnsTestSupport.CreatePolicy(
                externalRoute: ExternalDnsRoute.Disabled,
                campusRoute: DnsTestSupport.CreateCampusRoute()),
            campus,
            new StubExternalTransport());

        var result = await engine.ResolveAsync(
            DnsTestSupport.CreateQuery("host.internal.test", type: 28),
            4096);

        Assert.AreEqual((ushort)DnsResponseCode.ServerFailure, DnsProtocol.ReadResponseCode(result.Response));
        Assert.AreEqual(0, campusQueries);
    }

    [TestMethod]
    public async Task PolicyGenerationSwitchInvalidatesInflightPermissiveResponse()
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var external = new StubExternalTransport(async (query, _, _) =>
        {
            started.TrySetResult();
            await release.Task;
            return DnsTestSupport.CreateAddressResponse(query);
        });
        using var engine = new DnsBrokerEngine(
            DnsTestSupport.CreatePolicy(generation: 1),
            new StubCampusTransport(),
            external);

        var pending = engine.ResolveAsync(DnsTestSupport.CreateQuery("www.example.test"), 4096).AsTask();
        await started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        engine.UpdatePolicy(DnsTestSupport.CreatePolicy(generation: 2));
        release.TrySetResult();

        var staleResult = await pending;
        Assert.AreEqual(2L, staleResult.Generation);
        Assert.AreEqual((ushort)DnsResponseCode.ServerFailure, DnsProtocol.ReadResponseCode(staleResult.Response));

        var currentResult = await engine.ResolveAsync(DnsTestSupport.CreateQuery("www.example.test", 0x2222), 4096);
        Assert.AreEqual(2L, currentResult.Generation);
        Assert.AreEqual((ushort)DnsResponseCode.NoError, DnsProtocol.ReadResponseCode(currentResult.Response));
    }

    [TestMethod]
    public async Task QueryTimeoutReturnsServFailAndCancelsUpstream()
    {
        var cancellationObserved = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var external = new StubExternalTransport(async (_, _, cancellationToken) =>
        {
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                return [];
            }
            catch (OperationCanceledException)
            {
                cancellationObserved.TrySetResult();
                throw;
            }
        });
        using var engine = new DnsBrokerEngine(
            DnsTestSupport.CreatePolicy(queryTimeout: TimeSpan.FromMilliseconds(100)),
            new StubCampusTransport(),
            external);

        var result = await engine.ResolveAsync(DnsTestSupport.CreateQuery("timeout.example.test"), 4096);

        Assert.AreEqual((ushort)DnsResponseCode.ServerFailure, DnsProtocol.ReadResponseCode(result.Response));
        await cancellationObserved.Task.WaitAsync(TimeSpan.FromSeconds(2));
    }

    [TestMethod]
    public async Task CallerCancellationPropagates()
    {
        var external = new StubExternalTransport(async (_, _, cancellationToken) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return [];
        });
        using var engine = new DnsBrokerEngine(
            DnsTestSupport.CreatePolicy(),
            new StubCampusTransport(),
            external);
        using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await engine.ResolveAsync(
                DnsTestSupport.CreateQuery("cancel.example.test"),
                4096,
                cancellation.Token));
    }

    [TestMethod]
    public async Task ConcurrentQueryLimitSerializesUpstreamWork()
    {
        var firstStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var external = new StubExternalTransport(async (query, _, _) =>
        {
            firstStarted.TrySetResult();
            await release.Task;
            return DnsTestSupport.CreateAddressResponse(query);
        });
        using var engine = new DnsBrokerEngine(
            DnsTestSupport.CreatePolicy(),
            new StubCampusTransport(),
            external,
            maximumConcurrentQueries: 1);

        var first = engine.ResolveAsync(DnsTestSupport.CreateQuery("first.example.test"), 4096).AsTask();
        await firstStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));
        var second = engine.ResolveAsync(DnsTestSupport.CreateQuery("second.example.test"), 4096).AsTask();
        await Task.Delay(50);
        Assert.AreEqual(1, external.QueryCount);
        release.TrySetResult();

        var results = await Task.WhenAll(first, second);
        Assert.IsTrue(results.All(static result =>
            DnsProtocol.ReadResponseCode(result.Response) == (ushort)DnsResponseCode.NoError));
        Assert.AreEqual(2, external.QueryCount);
    }

    [TestMethod]
    public async Task CacheCapsTtlAndRewritesTransactionIdentifier()
    {
        var external = new StubExternalTransport((query, _, _) =>
            ValueTask.FromResult(DnsTestSupport.CreateAddressResponse(query, ttl: 600)));
        using var engine = new DnsBrokerEngine(
            DnsTestSupport.CreatePolicy(maximumCacheTtl: TimeSpan.FromSeconds(60)),
            new StubCampusTransport(),
            external);
        var firstQuery = DnsTestSupport.CreateQuery("cache.example.test", 0x1111);
        var secondQuery = DnsTestSupport.CreateQuery("cache.example.test", 0x2222);

        var first = await engine.ResolveAsync(firstQuery, 4096);
        var second = await engine.ResolveAsync(secondQuery, 4096);

        Assert.AreEqual(60U, DnsTestSupport.ReadFirstAnswerTtl(firstQuery, first.Response));
        Assert.IsTrue(second.FromCache);
        Assert.AreEqual((ushort)0x2222, BinaryPrimitives.ReadUInt16BigEndian(second.Response));
        Assert.IsLessThanOrEqualTo(60U, DnsTestSupport.ReadFirstAnswerTtl(secondQuery, second.Response));
        Assert.AreEqual(1, external.QueryCount);
    }

    [TestMethod]
    public async Task CacheEntryCountIsBounded()
    {
        var external = new StubExternalTransport();
        using var engine = new DnsBrokerEngine(
            DnsTestSupport.CreatePolicy(),
            new StubCampusTransport(),
            external,
            maximumCacheEntries: 2);

        await engine.ResolveAsync(DnsTestSupport.CreateQuery("one.example.test"), 4096);
        await engine.ResolveAsync(DnsTestSupport.CreateQuery("two.example.test"), 4096);
        await engine.ResolveAsync(DnsTestSupport.CreateQuery("three.example.test"), 4096);
        await engine.ResolveAsync(DnsTestSupport.CreateQuery("one.example.test", 0x4444), 4096);

        Assert.AreEqual(4, external.QueryCount, "The oldest response must be evicted at the configured bound.");
    }

    [TestMethod]
    public async Task NegativeCacheHonorsSoaMinimumTtl()
    {
        var time = new ManualTimeProvider();
        var external = new StubExternalTransport((query, _, _) =>
            ValueTask.FromResult(DnsTestSupport.CreateNxDomainResponse(query)));
        using var engine = new DnsBrokerEngine(
            DnsTestSupport.CreatePolicy(maximumCacheTtl: TimeSpan.FromMinutes(5)),
            new StubCampusTransport(),
            external,
            timeProvider: time);

        var first = await engine.ResolveAsync(DnsTestSupport.CreateQuery("missing.example.test"), 4096);
        time.Advance(TimeSpan.FromSeconds(29));
        var cached = await engine.ResolveAsync(
            DnsTestSupport.CreateQuery("missing.example.test", 0x3333),
            4096);
        time.Advance(TimeSpan.FromSeconds(2));
        var expired = await engine.ResolveAsync(
            DnsTestSupport.CreateQuery("missing.example.test", 0x4444),
            4096);

        Assert.AreEqual((ushort)DnsResponseCode.NameError, DnsProtocol.ReadResponseCode(first.Response));
        Assert.IsTrue(cached.FromCache);
        Assert.IsFalse(expired.FromCache);
        Assert.AreEqual(2, external.QueryCount);
    }

    [TestMethod]
    public async Task StrictParserRejectsMultipleQuestionsAndAnyType()
    {
        using var engine = new DnsBrokerEngine(
            DnsTestSupport.CreatePolicy(),
            new StubCampusTransport(),
            new StubExternalTransport());
        var multiple = DnsTestSupport.CreateQuery("www.example.test");
        BinaryPrimitives.WriteUInt16BigEndian(multiple.AsSpan(4), 2);
        var any = DnsTestSupport.CreateQuery("www.example.test", type: 255);

        var multipleResult = await engine.ResolveAsync(multiple, 4096);
        var anyResult = await engine.ResolveAsync(any, 4096);

        Assert.AreEqual((ushort)DnsResponseCode.FormatError, DnsProtocol.ReadResponseCode(multipleResult.Response));
        Assert.AreEqual((ushort)DnsResponseCode.NotImplemented, DnsProtocol.ReadResponseCode(anyResult.Response));
    }

    [TestMethod]
    public async Task CampusDnsEchoUsesBoundCampusSourceAddress()
    {
        using var echo = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        echo.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var echoPort = ((IPEndPoint)echo.LocalEndPoint!).Port;
        IPEndPoint? observedPeer = null;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var echoTask = Task.Run(async () =>
        {
            var buffer = new byte[4096];
            EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
            var received = await echo.ReceiveFromAsync(buffer, SocketFlags.None, remote, timeout.Token);
            observedPeer = (IPEndPoint)received.RemoteEndPoint;
            var parsed = DnsProtocol.ParseQuery(buffer.AsSpan(0, received.ReceivedBytes), 4096);
            var response = DnsTestSupport.CreateAddressResponse(parsed);
            await echo.SendToAsync(response, SocketFlags.None, received.RemoteEndPoint, timeout.Token);
        }, timeout.Token);

        using var engine = new DnsBrokerEngine(
            DnsTestSupport.CreatePolicy(
                campusRoute: DnsTestSupport.CreateCampusRoute(),
                externalRoute: ExternalDnsRoute.Disabled),
            new CampusDnsTransport(new BoundSocketFactory(), echoPort),
            new StubExternalTransport());
        var result = await engine.ResolveAsync(
            DnsTestSupport.CreateQuery("host.internal.test"),
            4096,
            timeout.Token);
        await echoTask;

        Assert.AreEqual((ushort)DnsResponseCode.NoError, DnsProtocol.ReadResponseCode(result.Response));
        Assert.IsNotNull(observedPeer);
        Assert.AreEqual(IPAddress.Loopback, observedPeer.Address);
    }
}
