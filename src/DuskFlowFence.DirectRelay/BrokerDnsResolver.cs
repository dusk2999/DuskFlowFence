using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace DuskFlowFence.DirectRelay;

/// <summary>
/// Resolves through the already policy-bound DuskFlowFence DNS Broker on loopback. It performs
/// DNS wire I/O directly and therefore cannot fall back to Windows DNS resolution.
/// </summary>
public sealed class BrokerDnsResolver : IHostResolver
{
    private const int MaximumDnsMessageLength = ushort.MaxValue;
    private const int MaximumReturnedAddresses = 32;
    private readonly IPEndPoint _brokerEndPoint;
    private readonly TimeSpan _queryTimeout;

    public BrokerDnsResolver(IPEndPoint brokerEndPoint, TimeSpan queryTimeout)
    {
        ArgumentNullException.ThrowIfNull(brokerEndPoint);
        if (!IPAddress.IsLoopback(brokerEndPoint.Address)
            || brokerEndPoint.Port is <= IPEndPoint.MinPort or > IPEndPoint.MaxPort)
        {
            throw new ArgumentException("The DNS Broker endpoint must be on loopback.", nameof(brokerEndPoint));
        }

        if (queryTimeout < TimeSpan.FromMilliseconds(100) || queryTimeout > TimeSpan.FromMinutes(1))
        {
            throw new ArgumentOutOfRangeException(nameof(queryTimeout));
        }

        _brokerEndPoint = brokerEndPoint;
        _queryTimeout = queryTimeout;
    }

    public async ValueTask<IReadOnlyList<IPAddress>> ResolveAsync(
        string host,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(host);
        var encodedName = EncodeDomainName(host);
        var addresses = new List<IPAddress>();
        Exception? lastFailure = null;
        var successfulQuery = false;

        foreach (var queryType in new ushort[] { 1, 28 })
        {
            try
            {
                var familyAddresses = await QueryAsync(encodedName, queryType, cancellationToken)
                    .ConfigureAwait(false);
                successfulQuery = true;
                addresses.AddRange(familyAddresses);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception) when (
                exception is SocketException or IOException or InvalidDataException or OperationCanceledException)
            {
                lastFailure = exception;
            }
        }

        if (!successfulQuery)
        {
            throw new SocketException((int)MapDnsFailure(lastFailure));
        }

        return addresses.Distinct().Take(MaximumReturnedAddresses).ToArray();
    }

    private async Task<IReadOnlyList<IPAddress>> QueryAsync(
        byte[] encodedName,
        ushort queryType,
        CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_queryTimeout);
        var queryId = checked((ushort)RandomNumberGenerator.GetInt32(ushort.MaxValue + 1));
        var query = BuildQuery(queryId, encodedName, queryType);
        var response = await QueryUdpAsync(query, timeout.Token).ConfigureAwait(false);
        if (IsTruncated(response))
        {
            response = await QueryTcpAsync(query, timeout.Token).ConfigureAwait(false);
        }

        return ParseResponse(response, queryId, queryType);
    }

    private async Task<byte[]> QueryUdpAsync(byte[] query, CancellationToken cancellationToken)
    {
        using var socket = new Socket(
            _brokerEndPoint.AddressFamily,
            SocketType.Dgram,
            ProtocolType.Udp);
        await socket.ConnectAsync(_brokerEndPoint, cancellationToken).ConfigureAwait(false);
        var sent = await socket.SendAsync(query, SocketFlags.None, cancellationToken).ConfigureAwait(false);
        if (sent != query.Length)
        {
            throw new IOException("The DNS Broker UDP query was not sent in full.");
        }

        var response = new byte[MaximumDnsMessageLength];
        var received = await socket.ReceiveAsync(response, SocketFlags.None, cancellationToken)
            .ConfigureAwait(false);
        if (received < 12)
        {
            throw new InvalidDataException("The DNS Broker returned a truncated DNS header.");
        }

        return response.AsSpan(0, received).ToArray();
    }

    private async Task<byte[]> QueryTcpAsync(byte[] query, CancellationToken cancellationToken)
    {
        using var socket = new Socket(
            _brokerEndPoint.AddressFamily,
            SocketType.Stream,
            ProtocolType.Tcp);
        await socket.ConnectAsync(_brokerEndPoint, cancellationToken).ConfigureAwait(false);
        using var stream = new NetworkStream(socket, ownsSocket: false);
        var prefix = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(prefix, checked((ushort)query.Length));
        await stream.WriteAsync(prefix, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(query, cancellationToken).ConfigureAwait(false);
        await stream.ReadExactlyAsync(prefix, cancellationToken).ConfigureAwait(false);
        var responseLength = BinaryPrimitives.ReadUInt16BigEndian(prefix);
        if (responseLength < 12)
        {
            throw new InvalidDataException("The DNS Broker returned a truncated DNS-over-TCP message.");
        }

        var response = new byte[responseLength];
        await stream.ReadExactlyAsync(response, cancellationToken).ConfigureAwait(false);
        return response;
    }

    private static byte[] BuildQuery(ushort queryId, byte[] encodedName, ushort queryType)
    {
        var query = new byte[12 + encodedName.Length + 4];
        BinaryPrimitives.WriteUInt16BigEndian(query, queryId);
        BinaryPrimitives.WriteUInt16BigEndian(query.AsSpan(2), 0x0100); // recursion desired
        BinaryPrimitives.WriteUInt16BigEndian(query.AsSpan(4), 1);
        encodedName.CopyTo(query, 12);
        var tail = query.AsSpan(12 + encodedName.Length);
        BinaryPrimitives.WriteUInt16BigEndian(tail, queryType);
        BinaryPrimitives.WriteUInt16BigEndian(tail[2..], 1); // IN
        return query;
    }

    private static List<IPAddress> ParseResponse(
        ReadOnlySpan<byte> response,
        ushort expectedId,
        ushort expectedType)
    {
        if (response.Length < 12 || BinaryPrimitives.ReadUInt16BigEndian(response) != expectedId)
        {
            throw new InvalidDataException("The DNS Broker response identifier is invalid.");
        }

        var flags = BinaryPrimitives.ReadUInt16BigEndian(response[2..]);
        if ((flags & 0x8000) == 0 || (flags & 0x7800) != 0 || (flags & 0x0200) != 0)
        {
            throw new InvalidDataException("The DNS Broker response flags are invalid.");
        }

        var responseCode = flags & 0x000f;
        if (responseCode == 3)
        {
            return [];
        }

        if (responseCode != 0)
        {
            throw new InvalidDataException("The DNS Broker returned a failure response.");
        }

        var questionCount = BinaryPrimitives.ReadUInt16BigEndian(response[4..]);
        var answerCount = BinaryPrimitives.ReadUInt16BigEndian(response[6..]);
        if (questionCount != 1 || answerCount > 4096)
        {
            throw new InvalidDataException("The DNS Broker response counts are invalid.");
        }

        var offset = 12;
        SkipName(response, ref offset);
        EnsureRemaining(response, offset, 4);
        var responseQuestionType = BinaryPrimitives.ReadUInt16BigEndian(response[offset..]);
        var responseQuestionClass = BinaryPrimitives.ReadUInt16BigEndian(response[(offset + 2)..]);
        offset += 4;
        if (responseQuestionType != expectedType || responseQuestionClass != 1)
        {
            throw new InvalidDataException("The DNS Broker response question does not match the query.");
        }

        var addresses = new List<IPAddress>();
        for (var index = 0; index < answerCount; index++)
        {
            SkipName(response, ref offset);
            EnsureRemaining(response, offset, 10);
            var recordType = BinaryPrimitives.ReadUInt16BigEndian(response[offset..]);
            var recordClass = BinaryPrimitives.ReadUInt16BigEndian(response[(offset + 2)..]);
            var dataLength = BinaryPrimitives.ReadUInt16BigEndian(response[(offset + 8)..]);
            offset += 10;
            EnsureRemaining(response, offset, dataLength);

            if (recordClass == 1
                && recordType == expectedType
                && dataLength == (expectedType == 1 ? 4 : 16))
            {
                addresses.Add(new IPAddress(response.Slice(offset, dataLength)));
            }

            offset += dataLength;
        }

        return addresses;
    }

    private static bool IsTruncated(ReadOnlySpan<byte> response) =>
        response.Length >= 4 && (BinaryPrimitives.ReadUInt16BigEndian(response[2..]) & 0x0200) != 0;

    private static byte[] EncodeDomainName(string host)
    {
        if (!host.Equals(host.Trim(), StringComparison.Ordinal)
            || host.Length is 0 or > 253
            || !host.All(static character => character <= 0x7f))
        {
            throw new ArgumentException("The DNS query host must be a normalized ASCII domain.", nameof(host));
        }

        var labels = host.TrimEnd('.').Split('.', StringSplitOptions.None);
        using var stream = new MemoryStream(host.Length + 2);
        foreach (var label in labels)
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            if (bytes.Length is 0 or > 63)
            {
                throw new ArgumentException("The DNS query contains an invalid label.", nameof(host));
            }

            stream.WriteByte(checked((byte)bytes.Length));
            stream.Write(bytes);
        }

        stream.WriteByte(0);
        return stream.ToArray();
    }

    private static void SkipName(ReadOnlySpan<byte> message, ref int offset)
    {
        var labels = 0;
        while (true)
        {
            EnsureRemaining(message, offset, 1);
            var length = message[offset++];
            if (length == 0)
            {
                return;
            }

            if ((length & 0xc0) == 0xc0)
            {
                EnsureRemaining(message, offset, 1);
                offset++;
                return;
            }

            if ((length & 0xc0) != 0 || length > 63 || ++labels > 127)
            {
                throw new InvalidDataException("The DNS Broker response name is invalid.");
            }

            EnsureRemaining(message, offset, length);
            offset += length;
        }
    }

    private static void EnsureRemaining(ReadOnlySpan<byte> message, int offset, int length)
    {
        if (offset < 0 || length < 0 || offset > message.Length - length)
        {
            throw new InvalidDataException("The DNS Broker response is truncated.");
        }
    }

    private static SocketError MapDnsFailure(Exception? exception) => exception switch
    {
        OperationCanceledException => SocketError.TimedOut,
        SocketException socketException => socketException.SocketErrorCode,
        _ => SocketError.HostNotFound,
    };
}
