using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace DuskFlowFence.DnsBroker;

public sealed class CampusDnsTransport : ICampusDnsTransport
{
    private readonly IBoundSocketFactory _socketFactory;
    private readonly int _dnsPort;

    public CampusDnsTransport(IBoundSocketFactory socketFactory, int dnsPort = 53)
    {
        _socketFactory = socketFactory ?? throw new ArgumentNullException(nameof(socketFactory));
        if (dnsPort is < 1 or > ushort.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(dnsPort));
        }

        _dnsPort = dnsPort;
    }

    public async ValueTask<byte[]> QueryAsync(
        DnsQuery query,
        CampusDnsRoute route,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(route);

        Exception? lastFailure = null;
        foreach (var server in route.Servers.Where(address =>
                     address.AddressFamily == route.Binding.SourceAddress.AddressFamily))
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var response = await QueryUdpAsync(query, server, route.Binding, cancellationToken)
                    .ConfigureAwait(false);
                if (!DnsProtocol.IsTruncated(response))
                {
                    return response;
                }

                return await QueryTcpAsync(query, server, route.Binding, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception) when (
                exception is SocketException or IOException or DnsTransportException)
            {
                lastFailure = exception;
            }
        }

        throw new DnsTransportException(
            "Every configured campus DNS server failed on the bound campus interface.",
            lastFailure ?? new InvalidOperationException("No campus DNS server matched the binding address family."));
    }

    private async ValueTask<byte[]> QueryUdpAsync(
        DnsQuery query,
        IPAddress server,
        OutboundBinding binding,
        CancellationToken cancellationToken)
    {
        using var socket = _socketFactory.CreateBoundSocket(binding, SocketType.Dgram, ProtocolType.Udp);
        await socket.ConnectAsync(new IPEndPoint(server, _dnsPort), cancellationToken).ConfigureAwait(false);
        var sent = await socket.SendAsync(query.WireMessage, SocketFlags.None, cancellationToken)
            .ConfigureAwait(false);
        if (sent != query.WireMessage.Length)
        {
            throw new DnsTransportException("The complete campus DNS datagram was not sent.");
        }

        var buffer = new byte[DnsProtocol.MaximumWireMessageLength];
        var received = await socket.ReceiveAsync(buffer, SocketFlags.None, cancellationToken)
            .ConfigureAwait(false);
        if (received < DnsProtocol.HeaderLength)
        {
            throw new DnsTransportException("Campus DNS returned a truncated datagram.");
        }

        return buffer.AsSpan(0, received).ToArray();
    }

    private async ValueTask<byte[]> QueryTcpAsync(
        DnsQuery query,
        IPAddress server,
        OutboundBinding binding,
        CancellationToken cancellationToken)
    {
        using var socket = _socketFactory.CreateBoundSocket(binding, SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(new IPEndPoint(server, _dnsPort), cancellationToken).ConfigureAwait(false);
        using var stream = new NetworkStream(socket, ownsSocket: false);

        var lengthPrefix = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(lengthPrefix, checked((ushort)query.WireMessage.Length));
        await stream.WriteAsync(lengthPrefix, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(query.WireMessage, cancellationToken).ConfigureAwait(false);

        await ReadExactlyAsync(stream, lengthPrefix, cancellationToken).ConfigureAwait(false);
        var responseLength = BinaryPrimitives.ReadUInt16BigEndian(lengthPrefix);
        if (responseLength < DnsProtocol.HeaderLength)
        {
            throw new DnsTransportException("Campus DNS returned an invalid TCP response length.");
        }

        var response = new byte[responseLength];
        await ReadExactlyAsync(stream, response, cancellationToken).ConfigureAwait(false);
        return response;
    }

    private static async ValueTask ReadExactlyAsync(
        Stream stream,
        Memory<byte> buffer,
        CancellationToken cancellationToken)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var count = await stream.ReadAsync(buffer[read..], cancellationToken).ConfigureAwait(false);
            if (count == 0)
            {
                throw new DnsTransportException("Campus DNS closed the TCP stream before the message was complete.");
            }

            read += count;
        }
    }
}
