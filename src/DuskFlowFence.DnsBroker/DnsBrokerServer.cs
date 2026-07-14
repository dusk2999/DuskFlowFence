using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace DuskFlowFence.DnsBroker;

public sealed class DnsBrokerServerOptions
{
    public DnsBrokerServerOptions(
        IPAddress ipv4ListenAddress,
        IPAddress ipv6ListenAddress,
        int port,
        int maximumQueryLength = 4096,
        int maximumConcurrentConnections = 256,
        TimeSpan? tcpClientIdleTimeout = null)
    {
        ArgumentNullException.ThrowIfNull(ipv4ListenAddress);
        ArgumentNullException.ThrowIfNull(ipv6ListenAddress);
        if (!IPAddress.IsLoopback(ipv4ListenAddress) ||
            ipv4ListenAddress.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new ArgumentException("The IPv4 DNS listener must use an IPv4 loopback address.", nameof(ipv4ListenAddress));
        }

        if (!IPAddress.IsLoopback(ipv6ListenAddress) ||
            ipv6ListenAddress.AddressFamily != AddressFamily.InterNetworkV6)
        {
            throw new ArgumentException("The IPv6 DNS listener must use an IPv6 loopback address.", nameof(ipv6ListenAddress));
        }

        if (port is < 0 or > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(port));
        }

        if (maximumQueryLength is < 512 or > 16 * 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumQueryLength));
        }

        if (maximumConcurrentConnections is < 1 or > 4096)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumConcurrentConnections));
        }

        var effectiveIdleTimeout = tcpClientIdleTimeout ?? TimeSpan.FromSeconds(30);
        if (effectiveIdleTimeout < TimeSpan.FromSeconds(1) || effectiveIdleTimeout > TimeSpan.FromMinutes(5))
        {
            throw new ArgumentOutOfRangeException(nameof(tcpClientIdleTimeout));
        }

        Ipv4ListenAddress = ipv4ListenAddress;
        Ipv6ListenAddress = ipv6ListenAddress;
        Port = port;
        MaximumQueryLength = maximumQueryLength;
        MaximumConcurrentConnections = maximumConcurrentConnections;
        TcpClientIdleTimeout = effectiveIdleTimeout;
    }

    public IPAddress Ipv4ListenAddress { get; }

    public IPAddress Ipv6ListenAddress { get; }

    public int Port { get; }

    public int MaximumQueryLength { get; }

    public int MaximumConcurrentConnections { get; }

    public TimeSpan TcpClientIdleTimeout { get; }
}

public sealed class DnsBrokerServer : IAsyncDisposable
{
    private readonly DnsBrokerEngine _engine;
    private readonly DnsBrokerServerOptions _options;
    private readonly Action<string>? _log;
    private readonly SemaphoreSlim _connectionLimit;
    private readonly SemaphoreSlim _udpOperationLimit;
    private readonly ConcurrentDictionary<long, Task> _operations = new();
    private readonly object _lifecycleLock = new();
    private CancellationTokenSource? _lifetimeCancellation;
    private Socket? _udp4;
    private Socket? _udp6;
    private Socket? _tcp4;
    private Socket? _tcp6;
    private Task? _completion;
    private int _listenPort;
    private long _nextOperationId;
    private bool _disposed;

    public DnsBrokerServer(
        DnsBrokerEngine engine,
        DnsBrokerServerOptions options,
        Action<string>? log = null)
    {
        _engine = engine ?? throw new ArgumentNullException(nameof(engine));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _log = log;
        _connectionLimit = new SemaphoreSlim(
            options.MaximumConcurrentConnections,
            options.MaximumConcurrentConnections);
        _udpOperationLimit = new SemaphoreSlim(
            options.MaximumConcurrentConnections,
            options.MaximumConcurrentConnections);
    }

    public int ListenPort
    {
        get
        {
            lock (_lifecycleLock)
            {
                if (_completion is null)
                {
                    throw new InvalidOperationException("The DNS Broker has not been started.");
                }

                return _listenPort;
            }
        }
    }

    public IReadOnlyList<IPEndPoint> ListenEndpoints
    {
        get
        {
            lock (_lifecycleLock)
            {
                if (_completion is null)
                {
                    throw new InvalidOperationException("The DNS Broker has not been started.");
                }

                return
                [
                    new IPEndPoint(_options.Ipv4ListenAddress, _listenPort),
                    new IPEndPoint(_options.Ipv6ListenAddress, _listenPort),
                ];
            }
        }
    }

    public Task Completion
    {
        get
        {
            lock (_lifecycleLock)
            {
                return _completion ??
                       throw new InvalidOperationException("The DNS Broker has not been started.");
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
                throw new InvalidOperationException("The DNS Broker has already been started.");
            }

            _lifetimeCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            try
            {
                BindListeners();
                _completion = RunListenersAsync(_lifetimeCancellation.Token);
            }
            catch
            {
                CloseListeners();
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
            CloseListeners();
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
            CloseListeners();
        }

        if (completion is not null)
        {
            await completion.ConfigureAwait(false);
        }

        lock (_lifecycleLock)
        {
            _lifetimeCancellation?.Dispose();
            _lifetimeCancellation = null;
            _connectionLimit.Dispose();
            _udpOperationLimit.Dispose();
        }
    }

    private void BindListeners()
    {
        _tcp4 = CreateSocket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        _tcp4.Bind(new IPEndPoint(_options.Ipv4ListenAddress, _options.Port));
        _tcp4.Listen(_options.MaximumConcurrentConnections);
        _listenPort = ((IPEndPoint)_tcp4.LocalEndPoint!).Port;

        _udp4 = CreateSocket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _udp4.Bind(new IPEndPoint(_options.Ipv4ListenAddress, _listenPort));

        _tcp6 = CreateSocket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
        _tcp6.DualMode = false;
        _tcp6.Bind(new IPEndPoint(_options.Ipv6ListenAddress, _listenPort));
        _tcp6.Listen(_options.MaximumConcurrentConnections);

        _udp6 = CreateSocket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp);
        _udp6.DualMode = false;
        _udp6.Bind(new IPEndPoint(_options.Ipv6ListenAddress, _listenPort));
    }

    private static Socket CreateSocket(
        AddressFamily addressFamily,
        SocketType socketType,
        ProtocolType protocolType)
    {
        var socket = new Socket(addressFamily, socketType, protocolType)
        {
            ExclusiveAddressUse = true,
        };
        if (socketType == SocketType.Stream)
        {
            socket.NoDelay = true;
        }

        return socket;
    }

    private async Task RunListenersAsync(CancellationToken cancellationToken)
    {
        var udp4 = _udp4!;
        var udp6 = _udp6!;
        var tcp4 = _tcp4!;
        var tcp6 = _tcp6!;
        var listeners = new[]
        {
            RunListenerGuardedAsync(() => RunUdpLoopAsync(udp4, cancellationToken)),
            RunListenerGuardedAsync(() => RunUdpLoopAsync(udp6, cancellationToken)),
            RunListenerGuardedAsync(() => RunTcpAcceptLoopAsync(tcp4, cancellationToken)),
            RunListenerGuardedAsync(() => RunTcpAcceptLoopAsync(tcp6, cancellationToken)),
        };

        try
        {
            await Task.WhenAll(listeners).ConfigureAwait(false);
        }
        finally
        {
            _lifetimeCancellation?.Cancel();
            CloseListeners();
            var pending = _operations.Values.ToArray();
            if (pending.Length > 0)
            {
                await Task.WhenAll(pending).ConfigureAwait(false);
            }
        }
    }

    private async Task RunListenerGuardedAsync(Func<Task> listener)
    {
        try
        {
            await listener().ConfigureAwait(false);
        }
        catch
        {
            _lifetimeCancellation?.Cancel();
            CloseListeners();
            throw;
        }
    }

    private async Task RunUdpLoopAsync(Socket listener, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            var buffer = new byte[_options.MaximumQueryLength + 1];
            EndPoint remote = listener.AddressFamily == AddressFamily.InterNetwork
                ? new IPEndPoint(IPAddress.Any, 0)
                : new IPEndPoint(IPAddress.IPv6Any, 0);
            SocketReceiveFromResult received;
            try
            {
                received = await listener.ReceiveFromAsync(
                        buffer,
                        SocketFlags.None,
                        remote,
                        cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception) when (
                cancellationToken.IsCancellationRequested &&
                exception is SocketException or ObjectDisposedException)
            {
                break;
            }

            if (received.RemoteEndPoint is not IPEndPoint peer || !IPAddress.IsLoopback(peer.Address))
            {
                continue;
            }

            var query = buffer.AsMemory(0, received.ReceivedBytes).ToArray();
            if (!_udpOperationLimit.Wait(0, CancellationToken.None))
            {
                continue;
            }

            TrackOperation(RunUdpQueryLimitedAsync(listener, peer, query, cancellationToken));
        }
    }

    private async Task RunUdpQueryLimitedAsync(
        Socket listener,
        IPEndPoint peer,
        byte[] query,
        CancellationToken cancellationToken)
    {
        try
        {
            await RunUdpQueryObservedAsync(listener, peer, query, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _udpOperationLimit.Release();
        }
    }

    private async Task RunUdpQueryObservedAsync(
        Socket listener,
        IPEndPoint peer,
        byte[] query,
        CancellationToken cancellationToken)
    {
        try
        {
            var result = await _engine.ResolveAsync(
                    query,
                    _options.MaximumQueryLength,
                    cancellationToken)
                .ConfigureAwait(false);
            var response = EnsureCurrentGeneration(query, result);
            await listener.SendToAsync(response, SocketFlags.None, peer, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception exception) when (
            exception is SocketException or ObjectDisposedException or IOException)
        {
            _log?.Invoke($"DNS Broker UDP operation failed: {exception.GetType().Name}.");
        }
    }

    private async Task RunTcpAcceptLoopAsync(Socket listener, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            Socket client;
            try
            {
                client = await listener.AcceptAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception) when (
                cancellationToken.IsCancellationRequested &&
                exception is SocketException or ObjectDisposedException)
            {
                break;
            }

            if (client.RemoteEndPoint is not IPEndPoint peer || !IPAddress.IsLoopback(peer.Address))
            {
                client.Dispose();
                continue;
            }

            if (!_connectionLimit.Wait(0, CancellationToken.None))
            {
                client.Dispose();
                continue;
            }

            TrackOperation(RunTcpClientObservedAsync(client, cancellationToken));
        }
    }

    private async Task RunTcpClientObservedAsync(Socket client, CancellationToken cancellationToken)
    {
        try
        {
            using (client)
            using (var closeOnCancellation = cancellationToken.Register(
                       static state => ((Socket)state!).Dispose(),
                       client))
            using (var stream = new NetworkStream(client, ownsSocket: false))
            {
                var lengthPrefix = new byte[2];
                while (!cancellationToken.IsCancellationRequested)
                {
                    using var idleTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    idleTimeout.CancelAfter(_options.TcpClientIdleTimeout);
                    var hasMessage = await TryReadExactlyAsync(stream, lengthPrefix, idleTimeout.Token)
                        .ConfigureAwait(false);
                    if (!hasMessage)
                    {
                        break;
                    }

                    var queryLength = BinaryPrimitives.ReadUInt16BigEndian(lengthPrefix);
                    if (queryLength < DnsProtocol.HeaderLength || queryLength > _options.MaximumQueryLength)
                    {
                        break;
                    }

                    var query = new byte[queryLength];
                    if (!await TryReadExactlyAsync(stream, query, idleTimeout.Token).ConfigureAwait(false))
                    {
                        break;
                    }

                    var result = await _engine.ResolveAsync(
                            query,
                            _options.MaximumQueryLength,
                            cancellationToken)
                        .ConfigureAwait(false);
                    var response = EnsureCurrentGeneration(query, result);
                    BinaryPrimitives.WriteUInt16BigEndian(lengthPrefix, checked((ushort)response.Length));
                    using var writeTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    writeTimeout.CancelAfter(_options.TcpClientIdleTimeout);
                    await stream.WriteAsync(lengthPrefix, writeTimeout.Token).ConfigureAwait(false);
                    await stream.WriteAsync(response, writeTimeout.Token).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (OperationCanceledException)
        {
            // Idle local clients are closed so they cannot exhaust the bounded listener.
        }
        catch (Exception exception) when (
            exception is SocketException or ObjectDisposedException or IOException)
        {
            _log?.Invoke($"DNS Broker TCP operation failed: {exception.GetType().Name}.");
        }
        finally
        {
            client.Dispose();
            _connectionLimit.Release();
        }
    }

    private byte[] EnsureCurrentGeneration(byte[] queryBytes, DnsResolutionResult result)
    {
        if (_engine.IsCurrentGeneration(result.Generation))
        {
            return result.Response;
        }

        try
        {
            var query = DnsProtocol.ParseQuery(queryBytes, _options.MaximumQueryLength);
            return DnsProtocol.CreateErrorResponse(queryBytes, query, DnsResponseCode.ServerFailure);
        }
        catch (DnsProtocolException)
        {
            return DnsProtocol.CreateErrorResponse(
                queryBytes,
                null,
                DnsResponseCode.ServerFailure);
        }
    }

    private void TrackOperation(Task task)
    {
        var operationId = Interlocked.Increment(ref _nextOperationId);
        if (!_operations.TryAdd(operationId, task))
        {
            throw new InvalidOperationException("A duplicate DNS operation identifier was generated.");
        }

        _ = task.ContinueWith(
            (_, state) =>
            {
                var (operations, id) = ((ConcurrentDictionary<long, Task>, long))state!;
                operations.TryRemove(id, out Task? _);
            },
            (_operations, operationId),
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    private static async ValueTask<bool> TryReadExactlyAsync(
        Stream stream,
        Memory<byte> buffer,
        CancellationToken cancellationToken)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer[offset..], cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                return false;
            }

            offset += read;
        }

        return true;
    }

    private void CloseListeners()
    {
        _udp4?.Dispose();
        _udp4 = null;
        _udp6?.Dispose();
        _udp6 = null;
        _tcp4?.Dispose();
        _tcp4 = null;
        _tcp6?.Dispose();
        _tcp6 = null;
    }
}
