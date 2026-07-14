using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using DuskFlowFence.DnsBroker;

namespace DuskFlowFence.Tests.Integration.DnsBroker;

internal static class DnsTestSupport
{
    public static byte[] CreateQuery(
        string name,
        ushort transactionId = 0x1234,
        ushort type = 1)
    {
        using var output = new MemoryStream();
        var header = new byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(header, transactionId);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(2), 0x0100);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(4), 1);
        output.Write(header);
        foreach (var label in name.TrimEnd('.').Split('.'))
        {
            var bytes = System.Text.Encoding.ASCII.GetBytes(label);
            output.WriteByte(checked((byte)bytes.Length));
            output.Write(bytes);
        }

        output.WriteByte(0);
        var questionTail = new byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(questionTail, type);
        BinaryPrimitives.WriteUInt16BigEndian(questionTail.AsSpan(2), 1);
        output.Write(questionTail);
        return output.ToArray();
    }

    public static byte[] CreateAddressResponse(DnsQuery query, uint ttl = 300)
    {
        var request = query.WireMessage.ToArray();
        var response = new byte[request.Length + 16];
        request.CopyTo(response, 0);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(2), 0x8180);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(6), 1);
        var offset = request.Length;
        response[offset] = 0xc0;
        response[offset + 1] = 0x0c;
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(offset + 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(offset + 4), 1);
        BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(offset + 6), ttl);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(offset + 10), 4);
        response[offset + 12] = 203;
        response[offset + 13] = 0;
        response[offset + 14] = 113;
        response[offset + 15] = 7;
        return response;
    }

    public static byte[] CreateNxDomainResponse(
        DnsQuery query,
        uint soaTtl = 120,
        uint soaMinimum = 30)
    {
        var request = query.WireMessage.ToArray();
        var response = new byte[request.Length + 34];
        request.CopyTo(response, 0);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(2), 0x8183);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(8), 1);
        var offset = request.Length;
        response[offset] = 0xc0;
        response[offset + 1] = 0x0c;
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(offset + 2), 6);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(offset + 4), 1);
        BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(offset + 6), soaTtl);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(offset + 10), 22);
        response[offset + 12] = 0;
        response[offset + 13] = 0;
        BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(offset + 14), 1);
        BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(offset + 18), 60);
        BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(offset + 22), 60);
        BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(offset + 26), 60);
        BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(offset + 30), soaMinimum);
        return response;
    }

    public static uint ReadFirstAnswerTtl(byte[] query, byte[] response)
    {
        return BinaryPrimitives.ReadUInt32BigEndian(response.AsSpan(query.Length + 6, 4));
    }

    public static DnsPolicySnapshot CreatePolicy(
        long generation = 1,
        ExternalDnsRoute? externalRoute = null,
        CampusDnsRoute? campusRoute = null,
        TimeSpan? maximumCacheTtl = null,
        TimeSpan? queryTimeout = null,
        IEnumerable<string>? exactDomains = null,
        IEnumerable<string>? dhcpSuffixes = null,
        IEnumerable<string>? userSuffixes = null)
    {
        return new DnsPolicySnapshot(
            generation,
            exactDomains ?? ["login.campus.test"],
            dhcpSuffixes ?? ["dhcp.campus.test"],
            userSuffixes ?? ["internal.test"],
            campusRoute,
            externalRoute ?? CreateExternalRoute(),
            queryTimeout ?? TimeSpan.FromSeconds(2),
            maximumCacheTtl ?? TimeSpan.FromMinutes(5));
    }

    public static ExternalDnsRoute CreateExternalRoute(
        ExternalDnsEgress egress = ExternalDnsEgress.Mobile)
    {
        var endpoint = new DohEndpoint(
            new Uri("https://resolver.test/dns-query"),
            [IPAddress.Loopback],
            "resolver.test",
            TimeSpan.FromSeconds(1));
        return ExternalDnsRoute.Create(
            egress,
            endpoint,
            new OutboundBinding(IPAddress.Loopback, NetworkInterface.LoopbackInterfaceIndex));
    }

    public static CampusDnsRoute CreateCampusRoute(IPAddress? server = null)
    {
        return new CampusDnsRoute(
            [server ?? IPAddress.Loopback],
            new OutboundBinding(IPAddress.Loopback, NetworkInterface.LoopbackInterfaceIndex));
    }

    public static async ValueTask<byte[]> QueryUdpAsync(int port, byte[] query)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, port));
        await socket.SendAsync(query, SocketFlags.None);
        var response = new byte[ushort.MaxValue];
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var length = await socket.ReceiveAsync(response, SocketFlags.None, timeout.Token);
        return response.AsSpan(0, length).ToArray();
    }

    public static async ValueTask<byte[]> QueryTcpAsync(int port, byte[] query)
    {
        using var client = new TcpClient(AddressFamily.InterNetwork);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await client.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
        using var stream = client.GetStream();
        var length = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)query.Length));
        await stream.WriteAsync(length, timeout.Token);
        await stream.WriteAsync(query, timeout.Token);
        await ReadExactlyAsync(stream, length, timeout.Token);
        var response = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
        await ReadExactlyAsync(stream, response, timeout.Token);
        return response;
    }

    private static async ValueTask ReadExactlyAsync(
        Stream stream,
        Memory<byte> buffer,
        CancellationToken cancellationToken)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer[offset..], cancellationToken);
            Assert.AreNotEqual(0, read, "TCP DNS stream closed before the response was complete.");
            offset += read;
        }
    }
}

internal sealed class StubCampusTransport : ICampusDnsTransport
{
    private readonly Func<DnsQuery, CampusDnsRoute, CancellationToken, ValueTask<byte[]>> _handler;

    public StubCampusTransport(
        Func<DnsQuery, CampusDnsRoute, CancellationToken, ValueTask<byte[]>>? handler = null)
    {
        _handler = handler ?? ((query, _, _) => ValueTask.FromResult(DnsTestSupport.CreateAddressResponse(query)));
    }

    public ValueTask<byte[]> QueryAsync(
        DnsQuery query,
        CampusDnsRoute route,
        CancellationToken cancellationToken)
    {
        return _handler(query, route, cancellationToken);
    }
}

internal sealed class StubExternalTransport : IExternalDnsTransport
{
    private readonly Func<DnsQuery, ExternalDnsRoute, CancellationToken, ValueTask<byte[]>> _handler;
    private int _queryCount;

    public StubExternalTransport(
        Func<DnsQuery, ExternalDnsRoute, CancellationToken, ValueTask<byte[]>>? handler = null)
    {
        _handler = handler ?? ((query, _, _) => ValueTask.FromResult(DnsTestSupport.CreateAddressResponse(query)));
    }

    public int QueryCount => Volatile.Read(ref _queryCount);

    public ValueTask<byte[]> QueryAsync(
        DnsQuery query,
        ExternalDnsRoute route,
        CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _queryCount);
        return _handler(query, route, cancellationToken);
    }
}

internal sealed class ThrowingBoundSocketFactory : IBoundSocketFactory
{
    public Socket CreateBoundSocket(
        OutboundBinding binding,
        SocketType socketType,
        ProtocolType protocolType)
    {
        throw new SocketException((int)SocketError.AddressNotAvailable);
    }
}

internal sealed class ManualTimeProvider : TimeProvider
{
    private DateTimeOffset _utcNow = DateTimeOffset.UtcNow;

    public override DateTimeOffset GetUtcNow()
    {
        return _utcNow;
    }

    public void Advance(TimeSpan duration)
    {
        _utcNow += duration;
    }
}
