using System.Buffers.Binary;
using System.Text;

namespace DuskFlowFence.DnsBroker;

public enum DnsResponseCode : byte
{
    NoError = 0,
    FormatError = 1,
    ServerFailure = 2,
    NameError = 3,
    NotImplemented = 4,
    Refused = 5,
}

public sealed class DnsProtocolException : Exception
{
    public DnsProtocolException(DnsResponseCode responseCode, string message)
        : base(message)
    {
        ResponseCode = responseCode;
    }

    public DnsResponseCode ResponseCode { get; }
}

public sealed class DnsQuery
{
    internal DnsQuery(
        byte[] wireBytes,
        ushort transactionId,
        ushort requestFlags,
        string name,
        ushort type,
        ushort queryClass,
        int questionEndOffset)
    {
        WireBytes = wireBytes;
        TransactionId = transactionId;
        RequestFlags = requestFlags;
        Name = name;
        Type = type;
        Class = queryClass;
        QuestionEndOffset = questionEndOffset;
    }

    public ReadOnlyMemory<byte> WireMessage => WireBytes;

    public ushort TransactionId { get; }

    public string Name { get; }

    public ushort Type { get; }

    public ushort Class { get; }

    internal byte[] WireBytes { get; }

    internal ushort RequestFlags { get; }

    internal int QuestionEndOffset { get; }
}

public static class DnsProtocol
{
    public const int HeaderLength = 12;
    public const int MaximumWireMessageLength = ushort.MaxValue;
    private const ushort QueryResponseFlag = 0x8000;
    private const ushort TruncatedFlag = 0x0200;
    private const ushort RecursionDesiredFlag = 0x0100;
    private const ushort RecursionAvailableFlag = 0x0080;
    private const ushort AuthenticDataFlag = 0x0020;
    private const ushort CheckingDisabledFlag = 0x0010;
    private const ushort OpcodeMask = 0x7800;
    private const ushort ReservedZFlag = 0x0040;
    private const ushort ResponseCodeMask = 0x000f;
    private const ushort AllowedQueryFlags =
        RecursionDesiredFlag | AuthenticDataFlag | CheckingDisabledFlag;
    private const ushort InternetClass = 1;
    private const ushort OptRecordType = 41;
    private static readonly HashSet<ushort> AllowedQueryTypes =
    [
        1,   // A
        2,   // NS
        5,   // CNAME
        6,   // SOA
        12,  // PTR
        15,  // MX
        16,  // TXT
        28,  // AAAA
        33,  // SRV
        35,  // NAPTR
        43,  // DS
        46,  // RRSIG
        48,  // DNSKEY
        52,  // TLSA
        64,  // SVCB
        65,  // HTTPS
        257, // CAA
    ];

    public static DnsQuery ParseQuery(ReadOnlySpan<byte> message, int maximumQueryLength)
    {
        if (maximumQueryLength < HeaderLength + 5 || maximumQueryLength > 16 * 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumQueryLength));
        }

        if (message.Length < HeaderLength || message.Length > maximumQueryLength)
        {
            throw new DnsProtocolException(DnsResponseCode.FormatError, "DNS query length is invalid.");
        }

        var id = ReadUInt16(message, 0);
        var flags = ReadUInt16(message, 2);
        var questionCount = ReadUInt16(message, 4);
        var answerCount = ReadUInt16(message, 6);
        var authorityCount = ReadUInt16(message, 8);
        var additionalCount = ReadUInt16(message, 10);

        if ((flags & ~AllowedQueryFlags) != 0 ||
            questionCount != 1 ||
            answerCount != 0 ||
            authorityCount != 0 ||
            additionalCount > 1)
        {
            throw new DnsProtocolException(DnsResponseCode.FormatError, "Only one standard DNS question is accepted.");
        }

        var offset = HeaderLength;
        var name = ReadUncompressedQueryName(message, ref offset);
        if (offset + 4 > message.Length)
        {
            throw new DnsProtocolException(DnsResponseCode.FormatError, "DNS question is truncated.");
        }

        var type = ReadUInt16(message, offset);
        var queryClass = ReadUInt16(message, offset + 2);
        offset += 4;
        var questionEndOffset = offset;

        if (queryClass != InternetClass)
        {
            throw new DnsProtocolException(DnsResponseCode.NotImplemented, "Only Internet-class DNS queries are supported.");
        }

        if (!AllowedQueryTypes.Contains(type))
        {
            throw new DnsProtocolException(DnsResponseCode.NotImplemented, "The DNS query type is not enabled.");
        }

        if (additionalCount == 1)
        {
            var additionalName = ReadUncompressedQueryName(message, ref offset, allowRoot: true);
            if (additionalName.Length != 0 || offset + 10 > message.Length)
            {
                throw new DnsProtocolException(DnsResponseCode.FormatError, "The EDNS record is malformed.");
            }

            var additionalType = ReadUInt16(message, offset);
            var udpPayloadSize = ReadUInt16(message, offset + 2);
            var extendedFlags = ReadUInt32(message, offset + 4);
            var dataLength = ReadUInt16(message, offset + 8);
            offset += 10;
            if (additionalType != OptRecordType ||
                udpPayloadSize < 512 ||
                (extendedFlags & 0xffff7fffU) != 0 ||
                offset + dataLength != message.Length)
            {
                throw new DnsProtocolException(DnsResponseCode.FormatError, "Only one terminal EDNS OPT record is accepted.");
            }

            var optionsEnd = offset + dataLength;
            while (offset < optionsEnd)
            {
                if (offset + 4 > optionsEnd)
                {
                    throw new DnsProtocolException(DnsResponseCode.FormatError, "An EDNS option header is truncated.");
                }

                var optionLength = ReadUInt16(message, offset + 2);
                offset += 4;
                if (offset + optionLength > optionsEnd)
                {
                    throw new DnsProtocolException(DnsResponseCode.FormatError, "An EDNS option value is truncated.");
                }

                offset += optionLength;
            }

        }

        if (offset != message.Length)
        {
            throw new DnsProtocolException(DnsResponseCode.FormatError, "DNS query contains trailing data.");
        }

        return new DnsQuery(
            message.ToArray(),
            id,
            flags,
            name,
            type,
            queryClass,
            questionEndOffset);
    }

    public static byte[] CreateErrorResponse(
        ReadOnlySpan<byte> originalMessage,
        DnsQuery? parsedQuery,
        DnsResponseCode responseCode)
    {
        var questionLength = parsedQuery is null ? 0 : parsedQuery.QuestionEndOffset - HeaderLength;
        var response = new byte[HeaderLength + questionLength];
        if (originalMessage.Length >= 2)
        {
            originalMessage[..2].CopyTo(response);
        }

        var requestFlags = parsedQuery?.RequestFlags ??
            (originalMessage.Length >= 4 ? ReadUInt16(originalMessage, 2) : (ushort)0);
        var responseFlags = (ushort)(
            QueryResponseFlag |
            RecursionAvailableFlag |
            (requestFlags & (RecursionDesiredFlag | CheckingDisabledFlag)) |
            (ushort)responseCode);
        WriteUInt16(response, 2, responseFlags);

        if (parsedQuery is not null)
        {
            WriteUInt16(response, 4, 1);
            parsedQuery.WireBytes.AsSpan(HeaderLength, questionLength).CopyTo(response.AsSpan(HeaderLength));
        }

        return response;
    }

    public static bool IsTruncated(ReadOnlySpan<byte> message)
    {
        return message.Length >= 4 && (ReadUInt16(message, 2) & TruncatedFlag) != 0;
    }

    public static DnsResponseAnalysis ValidateResponse(
        DnsQuery query,
        ReadOnlySpan<byte> response,
        TimeSpan maximumCacheTtl)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (response.Length < HeaderLength || response.Length > MaximumWireMessageLength)
        {
            throw new DnsProtocolException(DnsResponseCode.ServerFailure, "Upstream DNS response length is invalid.");
        }

        if (ReadUInt16(response, 0) != query.TransactionId)
        {
            throw new DnsProtocolException(DnsResponseCode.ServerFailure, "Upstream DNS transaction identifier does not match.");
        }

        var flags = ReadUInt16(response, 2);
        if ((flags & QueryResponseFlag) == 0 ||
            (flags & OpcodeMask) != 0 ||
            (flags & ReservedZFlag) != 0 ||
            (flags & TruncatedFlag) != 0)
        {
            throw new DnsProtocolException(DnsResponseCode.ServerFailure, "Upstream message is not a standard DNS response.");
        }

        var questionCount = ReadUInt16(response, 4);
        if (questionCount != 1)
        {
            throw new DnsProtocolException(DnsResponseCode.ServerFailure, "Upstream DNS response has an unexpected question count.");
        }

        var offset = HeaderLength;
        var responseName = ReadName(response, ref offset);
        if (offset + 4 > response.Length)
        {
            throw new DnsProtocolException(DnsResponseCode.ServerFailure, "Upstream DNS question is truncated.");
        }

        var responseType = ReadUInt16(response, offset);
        var responseClass = ReadUInt16(response, offset + 2);
        offset += 4;
        if (!string.Equals(responseName, query.Name, StringComparison.Ordinal) ||
            responseType != query.Type ||
            responseClass != query.Class)
        {
            throw new DnsProtocolException(DnsResponseCode.ServerFailure, "Upstream DNS question does not match the request.");
        }

        var answerCount = ReadUInt16(response, 6);
        var authorityCount = ReadUInt16(response, 8);
        var additionalCount = ReadUInt16(response, 10);
        var ttlFields = new List<DnsTtlField>();
        var containsIpv6Path = false;
        var soaMinimum = uint.MaxValue;
        ParseRecords(response, answerCount, ref offset, ttlFields, ref containsIpv6Path, ref soaMinimum);
        ParseRecords(response, authorityCount, ref offset, ttlFields, ref containsIpv6Path, ref soaMinimum);
        ParseRecords(response, additionalCount, ref offset, ttlFields, ref containsIpv6Path, ref soaMinimum);
        if (offset != response.Length)
        {
            throw new DnsProtocolException(DnsResponseCode.ServerFailure, "Upstream DNS response contains trailing data.");
        }

        var responseCode = (DnsResponseCode)(flags & ResponseCodeMask);
        var maximumSeconds = (uint)Math.Min(uint.MaxValue, Math.Floor(maximumCacheTtl.TotalSeconds));
        var cappedFields = ttlFields
            .Select(field => field with { InitialSeconds = Math.Min(field.InitialSeconds, maximumSeconds) })
            .ToArray();
        uint cacheSeconds = 0;
        if (responseCode == DnsResponseCode.NoError && answerCount > 0 && cappedFields.Length > 0)
        {
            cacheSeconds = cappedFields.Min(static field => field.InitialSeconds);
        }
        else if ((responseCode == DnsResponseCode.NameError ||
                  (responseCode == DnsResponseCode.NoError && answerCount == 0)) &&
                 soaMinimum != uint.MaxValue &&
                 cappedFields.Length > 0)
        {
            cacheSeconds = Math.Min(
                cappedFields.Min(static field => field.InitialSeconds),
                Math.Min(soaMinimum, maximumSeconds));
        }

        return new DnsResponseAnalysis(response.ToArray(), cappedFields, cacheSeconds, containsIpv6Path);
    }

    public static ushort ReadResponseCode(ReadOnlySpan<byte> response)
    {
        return response.Length < 4 ? ushort.MaxValue : (ushort)(ReadUInt16(response, 2) & ResponseCodeMask);
    }

    internal static ushort ReadUInt16(ReadOnlySpan<byte> data, int offset)
    {
        return BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, sizeof(ushort)));
    }

    internal static uint ReadUInt32(ReadOnlySpan<byte> data, int offset)
    {
        return BinaryPrimitives.ReadUInt32BigEndian(data.Slice(offset, sizeof(uint)));
    }

    internal static void WriteUInt16(Span<byte> data, int offset, ushort value)
    {
        BinaryPrimitives.WriteUInt16BigEndian(data.Slice(offset, sizeof(ushort)), value);
    }

    internal static void WriteUInt32(Span<byte> data, int offset, uint value)
    {
        BinaryPrimitives.WriteUInt32BigEndian(data.Slice(offset, sizeof(uint)), value);
    }

    private static string ReadUncompressedQueryName(
        ReadOnlySpan<byte> message,
        ref int offset,
        bool allowRoot = false)
    {
        var builder = new StringBuilder();
        var wireLength = 0;
        while (true)
        {
            if (offset >= message.Length)
            {
                throw new DnsProtocolException(DnsResponseCode.FormatError, "DNS name is truncated.");
            }

            var labelLength = message[offset++];
            wireLength++;
            if (labelLength == 0)
            {
                break;
            }

            if ((labelLength & 0xc0) != 0 || labelLength > 63 || offset + labelLength > message.Length)
            {
                throw new DnsProtocolException(DnsResponseCode.FormatError, "Compressed or invalid query names are not accepted.");
            }

            if (builder.Length > 0)
            {
                builder.Append('.');
            }

            for (var index = 0; index < labelLength; index++)
            {
                var value = message[offset + index];
                if (value is < 0x21 or > 0x7e || value == '.')
                {
                    throw new DnsProtocolException(DnsResponseCode.FormatError, "DNS query labels must use visible ASCII wire form.");
                }

                builder.Append(char.ToLowerInvariant((char)value));
            }

            offset += labelLength;
            wireLength += labelLength;
            if (wireLength > 255)
            {
                throw new DnsProtocolException(DnsResponseCode.FormatError, "DNS name exceeds 255 octets.");
            }
        }

        if (builder.Length == 0)
        {
            if (allowRoot)
            {
                return string.Empty;
            }

            throw new DnsProtocolException(DnsResponseCode.FormatError, "Root DNS questions are not accepted.");
        }

        return DomainName.Normalize(builder.ToString());
    }

    private static string ReadName(ReadOnlySpan<byte> message, ref int offset)
    {
        var builder = new StringBuilder();
        var current = offset;
        var jumped = false;
        var jumps = 0;
        var wireLength = 0;
        while (true)
        {
            if (current >= message.Length)
            {
                throw new DnsProtocolException(DnsResponseCode.ServerFailure, "DNS response name is truncated.");
            }

            var labelLength = message[current++];
            if ((labelLength & 0xc0) == 0xc0)
            {
                if (current >= message.Length)
                {
                    throw new DnsProtocolException(DnsResponseCode.ServerFailure, "DNS compression pointer is truncated.");
                }

                var pointer = ((labelLength & 0x3f) << 8) | message[current++];
                if (pointer >= message.Length || ++jumps > 32)
                {
                    throw new DnsProtocolException(DnsResponseCode.ServerFailure, "DNS compression pointer is invalid.");
                }

                if (!jumped)
                {
                    offset = current;
                    jumped = true;
                }

                current = pointer;
                continue;
            }

            if ((labelLength & 0xc0) != 0 || labelLength > 63 || current + labelLength > message.Length)
            {
                throw new DnsProtocolException(DnsResponseCode.ServerFailure, "DNS response label is invalid.");
            }

            wireLength++;
            if (labelLength == 0)
            {
                if (!jumped)
                {
                    offset = current;
                }

                break;
            }

            if (builder.Length > 0)
            {
                builder.Append('.');
            }

            for (var index = 0; index < labelLength; index++)
            {
                var value = message[current + index];
                if (value is < 0x21 or > 0x7e || value == '.')
                {
                    throw new DnsProtocolException(DnsResponseCode.ServerFailure, "DNS response name is not valid ASCII wire form.");
                }

                builder.Append(char.ToLowerInvariant((char)value));
            }

            current += labelLength;
            wireLength += labelLength;
            if (wireLength > 255)
            {
                throw new DnsProtocolException(DnsResponseCode.ServerFailure, "DNS response name exceeds 255 octets.");
            }
        }

        return builder.Length == 0 ? string.Empty : DomainName.Normalize(builder.ToString());
    }

    private static void ParseRecords(
        ReadOnlySpan<byte> response,
        ushort count,
        ref int offset,
        List<DnsTtlField> ttlFields,
        ref bool containsIpv6Path,
        ref uint soaMinimum)
    {
        for (var index = 0; index < count; index++)
        {
            _ = ReadName(response, ref offset);
            if (offset + 10 > response.Length)
            {
                throw new DnsProtocolException(DnsResponseCode.ServerFailure, "DNS resource record is truncated.");
            }

            var type = ReadUInt16(response, offset);
            var recordClass = ReadUInt16(response, offset + 2);
            containsIpv6Path |= type is 28 or 64 or 65;
            var ttlOffset = offset + 4;
            var ttl = ReadUInt32(response, ttlOffset);
            var dataLength = ReadUInt16(response, offset + 8);
            offset += 10;
            if (offset + dataLength > response.Length)
            {
                throw new DnsProtocolException(DnsResponseCode.ServerFailure, "DNS resource record data is truncated.");
            }

            if (type == 6)
            {
                var soaOffset = offset;
                _ = ReadName(response, ref soaOffset);
                _ = ReadName(response, ref soaOffset);
                if (soaOffset + 20 != offset + dataLength)
                {
                    throw new DnsProtocolException(DnsResponseCode.ServerFailure, "DNS SOA record data is malformed.");
                }

                soaMinimum = Math.Min(soaMinimum, ReadUInt32(response, soaOffset + 16));
            }

            if (type != OptRecordType)
            {
                if (recordClass != InternetClass)
                {
                    throw new DnsProtocolException(
                        DnsResponseCode.ServerFailure,
                        "DNS resource record uses an unexpected class.");
                }

                ttlFields.Add(new DnsTtlField(ttlOffset, ttl));
            }

            offset += dataLength;
        }
    }
}

public sealed class DnsResponseAnalysis
{
    internal DnsResponseAnalysis(
        byte[] wireBytes,
        IReadOnlyList<DnsTtlField> ttlFields,
        uint cacheSeconds,
        bool containsIpv6Path)
    {
        WireBytes = wireBytes;
        TtlFields = ttlFields;
        CacheSeconds = cacheSeconds;
        ContainsIpv6Path = containsIpv6Path;
    }

    public ReadOnlyMemory<byte> WireMessage => WireBytes;

    public uint CacheSeconds { get; }

    public bool ContainsIpv6Path { get; }

    internal byte[] WireBytes { get; }

    internal IReadOnlyList<DnsTtlField> TtlFields { get; }

    internal byte[] CreateCappedResponse(ushort transactionId, uint elapsedSeconds = 0)
    {
        var response = (byte[])WireBytes.Clone();
        DnsProtocol.WriteUInt16(response, 0, transactionId);
        foreach (var field in TtlFields)
        {
            var remaining = field.InitialSeconds > elapsedSeconds
                ? field.InitialSeconds - elapsedSeconds
                : 0;
            DnsProtocol.WriteUInt32(response, field.Offset, remaining);
        }

        return response;
    }
}

internal sealed record DnsTtlField(int Offset, uint InitialSeconds);
