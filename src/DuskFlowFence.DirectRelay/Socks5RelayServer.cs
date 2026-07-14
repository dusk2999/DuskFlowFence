using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace DuskFlowFence.DirectRelay;

public sealed class Socks5RelayServer : IAsyncDisposable
{
    private const int CopyBufferSize = 64 * 1024;
    private readonly TcpListener _listener;
    private readonly IOutboundConnector _connector;
    private readonly IOutboundDatagramConnector _datagramConnector;
    private readonly IRelayPolicyProvider _policyProvider;
    private readonly IRelayCredentialVerifier _credentialVerifier;
    private readonly RelayServerOptions _options;
    private readonly Action<string>? _log;
    private readonly SemaphoreSlim _sessionSlots;
    private readonly SemaphoreSlim _udpSlots;
    private readonly ConcurrentDictionary<long, Task> _sessions = new();
    private readonly object _lifecycleLock = new();
    private CancellationTokenSource? _lifetimeCancellation;
    private Task? _completion;
    private long _nextSessionId;
    private bool _disposed;

    public Socks5RelayServer(
        IPEndPoint listenEndPoint,
        IOutboundConnector connector,
        IOutboundDatagramConnector datagramConnector,
        IRelayPolicyProvider policyProvider,
        IRelayCredentialVerifier credentialVerifier,
        RelayServerOptions? options = null,
        Action<string>? log = null)
    {
        ArgumentNullException.ThrowIfNull(listenEndPoint);
        if (!IPAddress.IsLoopback(listenEndPoint.Address))
        {
            throw new ArgumentException("Direct Relay may listen only on a loopback address.", nameof(listenEndPoint));
        }

        _connector = connector ?? throw new ArgumentNullException(nameof(connector));
        _datagramConnector = datagramConnector ?? throw new ArgumentNullException(nameof(datagramConnector));
        _policyProvider = policyProvider ?? throw new ArgumentNullException(nameof(policyProvider));
        _credentialVerifier = credentialVerifier ?? throw new ArgumentNullException(nameof(credentialVerifier));
        _options = options ?? RelayServerOptions.Default;
        _log = log;
        _sessionSlots = new SemaphoreSlim(
            _options.MaximumConcurrentSessions,
            _options.MaximumConcurrentSessions);
        _udpSlots = new SemaphoreSlim(
            _options.MaximumConcurrentUdpDatagrams,
            _options.MaximumConcurrentUdpDatagrams);
        _listener = new TcpListener(listenEndPoint);
        _listener.Server.ExclusiveAddressUse = true;
        if (listenEndPoint.AddressFamily == AddressFamily.InterNetworkV6)
        {
            _listener.Server.DualMode = false;
        }
    }

    public IPEndPoint ListenEndPoint
    {
        get
        {
            lock (_lifecycleLock)
            {
                if (_completion is null)
                {
                    throw new InvalidOperationException("The relay has not been started.");
                }

                return (IPEndPoint)_listener.LocalEndpoint;
            }
        }
    }

    public Task Completion
    {
        get
        {
            lock (_lifecycleLock)
            {
                return _completion
                    ?? throw new InvalidOperationException("The relay has not been started.");
            }
        }
    }

    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        lock (_lifecycleLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_completion is not null)
            {
                throw new InvalidOperationException("The relay has already been started.");
            }

            _lifetimeCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            try
            {
                _listener.Start(_options.MaximumConcurrentSessions);
                _completion = AcceptLoopAsync(_lifetimeCancellation.Token);
            }
            catch
            {
                _lifetimeCancellation.Dispose();
                _lifetimeCancellation = null;
                throw;
            }
        }

        return Task.CompletedTask;
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        Task? completion;
        lock (_lifecycleLock)
        {
            completion = _completion;
            if (completion is null)
            {
                return;
            }

            _lifetimeCancellation!.Cancel();
            _listener.Stop();
        }

        await completion.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask DisposeAsync()
    {
        Task? completion;
        lock (_lifecycleLock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            completion = _completion;
            _lifetimeCancellation?.Cancel();
            _listener.Stop();
        }

        if (completion is not null)
        {
            await completion.ConfigureAwait(false);
        }

        lock (_lifecycleLock)
        {
            _lifetimeCancellation?.Dispose();
            _lifetimeCancellation = null;
        }

        _sessionSlots.Dispose();
        _udpSlots.Dispose();
    }

    private async Task AcceptLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                Socket client;
                try
                {
                    client = await _listener.AcceptSocketAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    break;
                }
                catch (SocketException) when (cancellationToken.IsCancellationRequested)
                {
                    break;
                }
                catch (ObjectDisposedException) when (cancellationToken.IsCancellationRequested)
                {
                    break;
                }

                if (client.RemoteEndPoint is not IPEndPoint remoteEndPoint
                    || !IPAddress.IsLoopback(remoteEndPoint.Address)
                    || !_sessionSlots.Wait(0, CancellationToken.None))
                {
                    client.Dispose();
                    continue;
                }

                client.NoDelay = true;
                var sessionId = Interlocked.Increment(ref _nextSessionId);
                var task = RunSessionObservedAsync(sessionId, client, cancellationToken);
                if (!_sessions.TryAdd(sessionId, task))
                {
                    client.Dispose();
                    _sessionSlots.Release();
                    throw new InvalidOperationException("A duplicate relay session identifier was generated.");
                }

                _ = task.ContinueWith(
                    (_, state) =>
                    {
                        var (sessions, id) = ((ConcurrentDictionary<long, Task>, long))state!;
                        sessions.TryRemove(id, out Task? _);
                    },
                    (_sessions, sessionId),
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
            }
        }
        finally
        {
            _lifetimeCancellation?.Cancel();
            var pendingSessions = _sessions.Values.ToArray();
            if (pendingSessions.Length > 0)
            {
                await Task.WhenAll(pendingSessions).ConfigureAwait(false);
            }
        }
    }

    private async Task RunSessionObservedAsync(long sessionId, Socket client, CancellationToken cancellationToken)
    {
        try
        {
            await RunSessionAsync(client, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Shutdown, idle expiration, handshake timeout and policy revocation are expected closures.
        }
        catch (Exception exception)
        {
            _log?.Invoke($"Direct Relay 会话 {sessionId} 已失败：{exception.GetType().Name}。");
        }
        finally
        {
            client.Dispose();
            _sessionSlots.Release();
        }
    }

    private async Task RunSessionAsync(Socket client, CancellationToken cancellationToken)
    {
        using var clientStream = new NetworkStream(client, ownsSocket: false);
        Socks5Request request;
        using (var handshakeCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            handshakeCancellation.CancelAfter(_options.HandshakeTimeout);
            using var closeClientOnHandshakeCancellation = handshakeCancellation.Token.Register(
                static state => ((Socket)state!).Dispose(),
                client);
            if (!await Socks5Protocol.NegotiateUsernamePasswordAsync(
                    clientStream,
                    _credentialVerifier,
                    handshakeCancellation.Token).ConfigureAwait(false))
            {
                return;
            }

            try
            {
                request = await Socks5Protocol.ReadRequestAsync(
                    clientStream,
                    handshakeCancellation.Token).ConfigureAwait(false);
            }
            catch (SocksProtocolException exception)
            {
                await TryWriteFailureAsync(
                    clientStream,
                    exception.Reply,
                    handshakeCancellation.Token).ConfigureAwait(false);
                return;
            }
        }

        using var policyLease = _policyProvider.Acquire();
        if (policyLease is null)
        {
            await TryWriteFailureAsync(
                clientStream,
                Socks5Reply.ConnectionNotAllowed,
                cancellationToken).ConfigureAwait(false);
            return;
        }

        using var sessionCancellation = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken,
            policyLease.Revocation);
        sessionCancellation.CancelAfter(_options.SessionIdleTimeout);
        using var closeClientOnSessionCancellation = sessionCancellation.Token.Register(
            static state => ((Socket)state!).Dispose(),
            client);

        switch (request.Command)
        {
            case Socks5Command.Connect:
                await RunConnectAsync(
                    client,
                    clientStream,
                    request.Destination,
                    policyLease.Snapshot,
                    sessionCancellation).ConfigureAwait(false);
                break;
            case Socks5Command.UdpAssociate:
                await RunUdpAssociateAsync(
                    client,
                    clientStream,
                    request.Destination,
                    policyLease.Snapshot,
                    sessionCancellation).ConfigureAwait(false);
                break;
            default:
                throw new InvalidOperationException("The validated SOCKS5 command is unsupported.");
        }
    }

    private async Task RunConnectAsync(
        Socket client,
        Stream clientStream,
        SocksDestination destination,
        RelayPolicySnapshot policy,
        CancellationTokenSource sessionCancellation)
    {
        Socket upstream;
        try
        {
            upstream = await _connector.ConnectAsync(
                destination,
                policy,
                sessionCancellation.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (sessionCancellation.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is SocketException or OutboundConnectionException or OutboundBindingException)
        {
            await TryWriteFailureAsync(
                clientStream,
                Socks5Protocol.MapConnectionFailure(exception),
                sessionCancellation.Token).ConfigureAwait(false);
            return;
        }

        using (upstream)
        using (var closeUpstreamOnCancellation = sessionCancellation.Token.Register(
                   static state => ((Socket)state!).Dispose(),
                   upstream))
        using (var upstreamStream = new NetworkStream(upstream, ownsSocket: false))
        {
            await Socks5Protocol.WriteReplyAsync(
                clientStream,
                Socks5Reply.Succeeded,
                upstream.LocalEndPoint,
                sessionCancellation.Token).ConfigureAwait(false);
            Touch(sessionCancellation);
            await RelayBidirectionallyAsync(
                clientStream,
                client,
                upstreamStream,
                upstream,
                sessionCancellation).ConfigureAwait(false);
        }
    }

    private async Task RunUdpAssociateAsync(
        Socket client,
        Stream clientStream,
        SocksDestination requestedClientEndPoint,
        RelayPolicySnapshot policy,
        CancellationTokenSource sessionCancellation)
    {
        if (client.RemoteEndPoint is not IPEndPoint controlClient
            || requestedClientEndPoint.Address is null
            || !IsAllowedUdpClientAddress(requestedClientEndPoint.Address, controlClient.Address))
        {
            await TryWriteFailureAsync(
                clientStream,
                Socks5Reply.ConnectionNotAllowed,
                sessionCancellation.Token).ConfigureAwait(false);
            return;
        }

        using var udpSocket = new Socket(controlClient.AddressFamily, SocketType.Dgram, ProtocolType.Udp)
        {
            ExclusiveAddressUse = true,
        };
        var loopback = controlClient.AddressFamily == AddressFamily.InterNetwork
            ? IPAddress.Loopback
            : IPAddress.IPv6Loopback;
        udpSocket.Bind(new IPEndPoint(loopback, 0));
        using var closeUdpOnCancellation = sessionCancellation.Token.Register(
            static state => ((Socket)state!).Dispose(),
            udpSocket);

        await Socks5Protocol.WriteReplyAsync(
            clientStream,
            Socks5Reply.Succeeded,
            udpSocket.LocalEndPoint,
            sessionCancellation.Token).ConfigureAwait(false);
        Touch(sessionCancellation);

        var udpLoop = RunUdpLoopAsync(
            udpSocket,
            controlClient.Address,
            requestedClientEndPoint.Port,
            policy,
            sessionCancellation);
        var controlLoop = MonitorUdpControlConnectionAsync(clientStream, sessionCancellation.Token);
        await Task.WhenAny(udpLoop, controlLoop).ConfigureAwait(false);
        sessionCancellation.Cancel();
        await IgnoreExpectedAssociationClosureAsync(udpLoop, controlLoop).ConfigureAwait(false);
    }

    private async Task RunUdpLoopAsync(
        Socket relaySocket,
        IPAddress expectedClientAddress,
        int requestedClientPort,
        RelayPolicySnapshot policy,
        CancellationTokenSource sessionCancellation)
    {
        var buffer = new byte[_options.MaximumUdpDatagramSize];
        var flows = new ConcurrentDictionary<SocksDestination, UdpFlow>();
        var responseTasks = new ConcurrentBag<Task>();
        IPEndPoint? lockedClientEndPoint = requestedClientPort == 0
            ? null
            : new IPEndPoint(expectedClientAddress, requestedClientPort);

        try
        {
            while (!sessionCancellation.IsCancellationRequested)
            {
                var receiveFrom = (EndPoint)new IPEndPoint(
                    expectedClientAddress.AddressFamily == AddressFamily.InterNetwork
                        ? IPAddress.Any
                        : IPAddress.IPv6Any,
                    0);
                SocketReceiveMessageFromResult received;
                try
                {
                    received = await relaySocket.ReceiveMessageFromAsync(
                        buffer,
                        SocketFlags.None,
                        receiveFrom,
                        sessionCancellation.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (sessionCancellation.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception exception) when (
                    sessionCancellation.IsCancellationRequested
                    && exception is SocketException or ObjectDisposedException)
                {
                    break;
                }

                if ((received.SocketFlags & SocketFlags.Truncated) != 0
                    || received.RemoteEndPoint is not IPEndPoint sender
                    || !AddressesEqual(sender.Address, expectedClientAddress)
                    || (lockedClientEndPoint is not null && sender.Port != lockedClientEndPoint.Port))
                {
                    continue;
                }

                Socks5UdpDatagram datagram;
                try
                {
                    datagram = Socks5Protocol.ParseUdpDatagram(
                        buffer.AsSpan(0, received.ReceivedBytes));
                }
                catch (SocksProtocolException)
                {
                    continue;
                }

                lockedClientEndPoint ??= sender;
                Touch(sessionCancellation);
                var flow = await GetOrCreateUdpFlowAsync(
                    datagram.Destination,
                    policy,
                    relaySocket,
                    lockedClientEndPoint,
                    flows,
                    responseTasks,
                    sessionCancellation).ConfigureAwait(false);
                if (flow is null)
                {
                    continue;
                }

                try
                {
                    flow.Touch();
                    var payload = buffer.AsMemory(
                        datagram.PayloadOffset,
                        received.ReceivedBytes - datagram.PayloadOffset);
                    var sent = await flow.Socket.SendAsync(
                        payload,
                        SocketFlags.None,
                        sessionCancellation.Token).ConfigureAwait(false);
                    if (sent != payload.Length)
                    {
                        RemoveUdpFlow(flows, flow);
                    }
                }
                catch (Exception exception) when (
                    exception is SocketException or ObjectDisposedException or OperationCanceledException)
                {
                    RemoveUdpFlow(flows, flow);
                    if (sessionCancellation.IsCancellationRequested)
                    {
                        break;
                    }
                }
            }
        }
        finally
        {
            foreach (var flow in flows.Values.ToArray())
            {
                RemoveUdpFlow(flows, flow);
            }

            var tasks = responseTasks.ToArray();
            if (tasks.Length > 0)
            {
                await IgnoreExpectedAssociationClosureAsync(tasks).ConfigureAwait(false);
            }
        }
    }

    private async ValueTask<UdpFlow?> GetOrCreateUdpFlowAsync(
        SocksDestination destination,
        RelayPolicySnapshot policy,
        Socket relaySocket,
        IPEndPoint clientEndPoint,
        ConcurrentDictionary<SocksDestination, UdpFlow> flows,
        ConcurrentBag<Task> responseTasks,
        CancellationTokenSource sessionCancellation)
    {
        if (flows.TryGetValue(destination, out var existing))
        {
            return existing;
        }

        if (flows.Count >= _options.MaximumUdpFlowsPerSession
            || !_udpSlots.Wait(0, CancellationToken.None))
        {
            return null;
        }

        Socket? outbound = null;
        try
        {
            using var connectCancellation = CancellationTokenSource.CreateLinkedTokenSource(
                sessionCancellation.Token);
            connectCancellation.CancelAfter(_options.UdpResponseTimeout);
            outbound = await _datagramConnector.ConnectDatagramAsync(
                destination,
                policy,
                connectCancellation.Token).ConfigureAwait(false);
            var flow = new UdpFlow(
                destination,
                outbound,
                _options.UdpFlowIdleTimeout,
                sessionCancellation.Token);
            outbound = null;
            if (!flows.TryAdd(destination, flow))
            {
                flow.Dispose();
                _udpSlots.Release();
                return flows.TryGetValue(destination, out existing) ? existing : null;
            }

            var responseTask = RunUdpFlowResponsesAsync(
                flow,
                relaySocket,
                clientEndPoint,
                flows,
                sessionCancellation);
            responseTasks.Add(responseTask);
            return flow;
        }
        catch (OperationCanceledException) when (
            sessionCancellation.IsCancellationRequested)
        {
            outbound?.Dispose();
            _udpSlots.Release();
            return null;
        }
        catch (Exception exception) when (
            exception is SocketException
                or OutboundConnectionException
                or OutboundBindingException
                or OperationCanceledException)
        {
            outbound?.Dispose();
            _udpSlots.Release();
            return null;
        }
    }

    private async Task RunUdpFlowResponsesAsync(
        UdpFlow flow,
        Socket relaySocket,
        IPEndPoint clientEndPoint,
        ConcurrentDictionary<SocksDestination, UdpFlow> flows,
        CancellationTokenSource sessionCancellation)
    {
        var responsePayload = new byte[_options.MaximumUdpDatagramSize];
        try
        {
            while (!flow.CancellationToken.IsCancellationRequested)
            {
                var received = await flow.Socket.ReceiveAsync(
                    responsePayload,
                    SocketFlags.None,
                    flow.CancellationToken).ConfigureAwait(false);
                if (flow.Socket.RemoteEndPoint is not IPEndPoint remoteEndPoint)
                {
                    break;
                }

                var response = Socks5Protocol.BuildUdpDatagram(
                    remoteEndPoint,
                    responsePayload.AsSpan(0, received));
                if (response.Length > _options.MaximumUdpDatagramSize)
                {
                    continue;
                }

                flow.Touch();
                Touch(sessionCancellation);
                await relaySocket.SendToAsync(
                    response,
                    SocketFlags.None,
                    clientEndPoint,
                    sessionCancellation.Token).ConfigureAwait(false);
            }
        }
        catch (Exception exception) when (
            exception is OperationCanceledException
                or SocketException
                or ObjectDisposedException)
        {
        }
        finally
        {
            RemoveUdpFlow(flows, flow);
        }
    }

    private void RemoveUdpFlow(
        ConcurrentDictionary<SocksDestination, UdpFlow> flows,
        UdpFlow flow)
    {
        var pair = new KeyValuePair<SocksDestination, UdpFlow>(flow.Destination, flow);
        if (((ICollection<KeyValuePair<SocksDestination, UdpFlow>>)flows).Remove(pair))
        {
            flow.Dispose();
            _udpSlots.Release();
        }
    }

    private async Task RelayBidirectionallyAsync(
        Stream clientStream,
        Socket client,
        Stream upstreamStream,
        Socket upstream,
        CancellationTokenSource sessionCancellation)
    {
        var clientToUpstream = PumpAsync(
            clientStream,
            upstreamStream,
            upstream,
            sessionCancellation);
        var upstreamToClient = PumpAsync(
            upstreamStream,
            clientStream,
            client,
            sessionCancellation);
        var first = await Task.WhenAny(clientToUpstream, upstreamToClient).ConfigureAwait(false);

        if (!first.IsCompletedSuccessfully)
        {
            AbortSocket(client);
            AbortSocket(upstream);
        }

        await Task.WhenAll(clientToUpstream, upstreamToClient).ConfigureAwait(false);
    }

    private async Task PumpAsync(
        Stream source,
        Stream destination,
        Socket destinationSocket,
        CancellationTokenSource sessionCancellation)
    {
        var buffer = new byte[CopyBufferSize];
        while (true)
        {
            var read = await source.ReadAsync(buffer, sessionCancellation.Token).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            Touch(sessionCancellation);
            await destination.WriteAsync(buffer.AsMemory(0, read), sessionCancellation.Token)
                .ConfigureAwait(false);
            Touch(sessionCancellation);
        }

        try
        {
            destinationSocket.Shutdown(SocketShutdown.Send);
        }
        catch (SocketException)
        {
            // The peer may already have closed the connection.
        }
        catch (ObjectDisposedException)
        {
            // Session cancellation closes sockets to interrupt pending I/O.
        }
    }

    private static async Task MonitorUdpControlConnectionAsync(
        Stream clientStream,
        CancellationToken cancellationToken)
    {
        var buffer = new byte[1];
        _ = await clientStream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        // EOF or any post-association TCP data terminates the association.
    }

    private static async Task IgnoreExpectedAssociationClosureAsync(params Task[] tasks)
    {
        try
        {
            await Task.WhenAll(tasks).ConfigureAwait(false);
        }
        catch (Exception exception) when (
            exception is OperationCanceledException or SocketException or ObjectDisposedException or IOException)
        {
        }
    }

    private static bool IsAllowedUdpClientAddress(IPAddress requested, IPAddress controlClient)
    {
        if (requested.Equals(IPAddress.Any) || requested.Equals(IPAddress.IPv6Any))
        {
            return true;
        }

        return IPAddress.IsLoopback(requested) && AddressesEqual(requested, controlClient);
    }

    private static bool AddressesEqual(IPAddress first, IPAddress second)
    {
        if (first.IsIPv4MappedToIPv6)
        {
            first = first.MapToIPv4();
        }

        if (second.IsIPv4MappedToIPv6)
        {
            second = second.MapToIPv4();
        }

        return first.Equals(second);
    }

    private void Touch(CancellationTokenSource sessionCancellation)
    {
        if (!sessionCancellation.IsCancellationRequested)
        {
            sessionCancellation.CancelAfter(_options.SessionIdleTimeout);
        }
    }

    private static void AbortSocket(Socket socket)
    {
        try
        {
            socket.Shutdown(SocketShutdown.Both);
        }
        catch (SocketException)
        {
        }
        catch (ObjectDisposedException)
        {
        }

        socket.Dispose();
    }

    private static async ValueTask TryWriteFailureAsync(
        Stream clientStream,
        Socks5Reply reply,
        CancellationToken cancellationToken)
    {
        try
        {
            await Socks5Protocol.WriteReplyAsync(
                clientStream,
                reply,
                null,
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (
            exception is IOException or SocketException or ObjectDisposedException or OperationCanceledException)
        {
            // The client disconnected or the policy revoked before the failure reply was delivered.
        }
    }

    private sealed class UdpFlow : IDisposable
    {
        private readonly object _sync = new();
        private readonly CancellationTokenSource _cancellation;
        private readonly CancellationTokenRegistration _closeOnCancellation;
        private readonly TimeSpan _idleTimeout;
        private bool _disposed;

        public UdpFlow(
            SocksDestination destination,
            Socket socket,
            TimeSpan idleTimeout,
            CancellationToken sessionCancellation)
        {
            Destination = destination;
            Socket = socket;
            _idleTimeout = idleTimeout;
            _cancellation = CancellationTokenSource.CreateLinkedTokenSource(sessionCancellation);
            _closeOnCancellation = _cancellation.Token.Register(
                static state => ((Socket)state!).Dispose(),
                Socket);
            _cancellation.CancelAfter(idleTimeout);
        }

        public SocksDestination Destination { get; }

        public Socket Socket { get; }

        public CancellationToken CancellationToken => _cancellation.Token;

        public void Touch()
        {
            lock (_sync)
            {
                if (!_disposed && !_cancellation.IsCancellationRequested)
                {
                    _cancellation.CancelAfter(_idleTimeout);
                }
            }
        }

        public void Dispose()
        {
            lock (_sync)
            {
                if (_disposed)
                {
                    return;
                }

                _disposed = true;
                _cancellation.Cancel();
                _closeOnCancellation.Dispose();
                Socket.Dispose();
                _cancellation.Dispose();
            }
        }
    }
}
