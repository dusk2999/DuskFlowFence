using System.Buffers.Binary;
using System.Net;

namespace DuskFlowFence.LeakTesting;

public sealed class PcapNgFormatException(string message) : IOException(message);

public static class PcapNgPacketReader
{
    private const uint SectionHeaderBlock = 0x0A0D0D0A;
    private const uint InterfaceDescriptionBlock = 0x00000001;
    private const uint SimplePacketBlock = 0x00000003;
    private const uint EnhancedPacketBlock = 0x00000006;
    private const uint LittleEndianByteOrderMagic = 0x1A2B3C4D;
    private const int MaximumBlockBytes = 2 * 1024 * 1024;
    private const ushort LinkTypeEthernet = 1;
    private const ushort LinkTypeRaw = 101;
    private const ushort LinkTypeIpv4 = 228;
    private const ushort LinkTypeIpv6 = 229;

    public static IReadOnlyList<CapturedPacket> Read(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (!stream.CanRead)
        {
            throw new ArgumentException("The PCAPNG stream must be readable.", nameof(stream));
        }

        var packets = new List<CapturedPacket>();
        var linkTypes = new List<ushort>();
        var sawSection = false;
        long packetNumber = 0;
        Span<byte> header = stackalloc byte[8];
        Span<byte> trailer = stackalloc byte[4];
        while (TryReadExactly(stream, header))
        {
            var blockType = BinaryPrimitives.ReadUInt32LittleEndian(header);
            var totalLength = BinaryPrimitives.ReadUInt32LittleEndian(header[4..]);
            if (totalLength is < 12 or > MaximumBlockBytes || totalLength % 4 != 0)
            {
                throw new PcapNgFormatException("A PCAPNG block length is invalid.");
            }

            var bodyLength = checked((int)totalLength - 12);
            var body = new byte[bodyLength];
            ReadExactly(stream, body);
            ReadExactly(stream, trailer);
            if (BinaryPrimitives.ReadUInt32LittleEndian(trailer) != totalLength)
            {
                throw new PcapNgFormatException("A PCAPNG block trailer is inconsistent.");
            }

            switch (blockType)
            {
                case SectionHeaderBlock:
                    if (body.Length < 16
                        || BinaryPrimitives.ReadUInt32LittleEndian(body) != LittleEndianByteOrderMagic)
                    {
                        throw new PcapNgFormatException(
                            "Only little-endian PCAPNG sections are supported.");
                    }

                    sawSection = true;
                    linkTypes.Clear();
                    break;
                case InterfaceDescriptionBlock:
                    EnsureSection(sawSection);
                    if (body.Length < 8)
                    {
                        throw new PcapNgFormatException(
                            "A PCAPNG interface description is truncated.");
                    }

                    linkTypes.Add(BinaryPrimitives.ReadUInt16LittleEndian(body));
                    break;
                case EnhancedPacketBlock:
                    EnsureSection(sawSection);
                    ParseEnhancedPacket(body, linkTypes, ++packetNumber, packets);
                    break;
                case SimplePacketBlock:
                    EnsureSection(sawSection);
                    ParseSimplePacket(body, linkTypes, ++packetNumber, packets);
                    break;
            }
        }

        if (!sawSection)
        {
            throw new PcapNgFormatException("The input does not contain a PCAPNG section.");
        }

        return packets;
    }

    private static void ParseEnhancedPacket(
        ReadOnlySpan<byte> body,
        List<ushort> linkTypes,
        long packetNumber,
        ICollection<CapturedPacket> packets)
    {
        if (body.Length < 20)
        {
            throw new PcapNgFormatException("An enhanced packet block is truncated.");
        }

        var interfaceId = BinaryPrimitives.ReadUInt32LittleEndian(body);
        var capturedLength = BinaryPrimitives.ReadUInt32LittleEndian(body[12..]);
        if (interfaceId >= linkTypes.Count
            || capturedLength > body.Length - 20)
        {
            throw new PcapNgFormatException("An enhanced packet block is inconsistent.");
        }

        TryParsePacket(
            body.Slice(20, checked((int)capturedLength)),
            linkTypes[checked((int)interfaceId)],
            packetNumber,
            packets);
    }

    private static void ParseSimplePacket(
        ReadOnlySpan<byte> body,
        List<ushort> linkTypes,
        long packetNumber,
        ICollection<CapturedPacket> packets)
    {
        if (body.Length < 4 || linkTypes.Count == 0)
        {
            throw new PcapNgFormatException("A simple packet block is inconsistent.");
        }

        var originalLength = BinaryPrimitives.ReadUInt32LittleEndian(body);
        var capturedLength = Math.Min(body.Length - 4, checked((int)originalLength));
        TryParsePacket(body.Slice(4, capturedLength), linkTypes[0], packetNumber, packets);
    }

    private static void TryParsePacket(
        ReadOnlySpan<byte> frame,
        ushort linkType,
        long packetNumber,
        ICollection<CapturedPacket> packets)
    {
        var networkPacket = frame;
        ushort etherType = 0;
        switch (linkType)
        {
            case LinkTypeEthernet:
                if (frame.Length < 14)
                {
                    return;
                }

                etherType = BinaryPrimitives.ReadUInt16BigEndian(frame[12..]);
                var offset = 14;
                while (etherType is 0x8100 or 0x88A8)
                {
                    if (frame.Length < offset + 4)
                    {
                        return;
                    }

                    etherType = BinaryPrimitives.ReadUInt16BigEndian(frame[(offset + 2)..]);
                    offset += 4;
                }

                networkPacket = frame[offset..];
                break;
            case LinkTypeRaw:
                if (frame.IsEmpty)
                {
                    return;
                }

                etherType = (frame[0] >> 4) switch
                {
                    4 => 0x0800,
                    6 => 0x86DD,
                    _ => (ushort)0,
                };
                break;
            case LinkTypeIpv4:
                etherType = 0x0800;
                break;
            case LinkTypeIpv6:
                etherType = 0x86DD;
                break;
            default:
                return;
        }

        CapturedPacket? parsed = etherType switch
        {
            0x0800 => ParseIpv4(networkPacket, packetNumber, frame.Length),
            0x86DD => ParseIpv6(networkPacket, packetNumber, frame.Length),
            _ => null,
        };
        if (parsed is not null)
        {
            packets.Add(parsed);
        }
    }

    private static CapturedPacket? ParseIpv4(
        ReadOnlySpan<byte> packet,
        long packetNumber,
        int capturedLength)
    {
        if (packet.Length < 20 || packet[0] >> 4 != 4)
        {
            return null;
        }

        var headerLength = (packet[0] & 0x0F) * 4;
        if (headerLength < 20 || packet.Length < headerLength)
        {
            return null;
        }

        var source = new IPAddress(packet.Slice(12, 4));
        var destination = new IPAddress(packet.Slice(16, 4));
        var protocol = ToProtocol(packet[9]);
        var fragment = BinaryPrimitives.ReadUInt16BigEndian(packet[6..]);
        var firstFragment = (fragment & 0x1FFF) == 0;
        ReadPorts(
            firstFragment ? packet[headerLength..] : [],
            protocol,
            out var sourcePort,
            out var destinationPort);
        return new CapturedPacket(
            packetNumber,
            source,
            destination,
            protocol,
            sourcePort,
            destinationPort,
            capturedLength);
    }

    private static CapturedPacket? ParseIpv6(
        ReadOnlySpan<byte> packet,
        long packetNumber,
        int capturedLength)
    {
        if (packet.Length < 40 || packet[0] >> 4 != 6)
        {
            return null;
        }

        var source = new IPAddress(packet.Slice(8, 16));
        var destination = new IPAddress(packet.Slice(24, 16));
        var nextHeader = packet[6];
        var offset = 40;
        var firstFragment = true;
        for (var extensionCount = 0; extensionCount < 8; extensionCount++)
        {
            if (nextHeader is 0 or 43 or 60)
            {
                if (packet.Length < offset + 2)
                {
                    return null;
                }

                var extensionLength = (packet[offset + 1] + 1) * 8;
                nextHeader = packet[offset];
                offset = checked(offset + extensionLength);
            }
            else if (nextHeader == 44)
            {
                if (packet.Length < offset + 8)
                {
                    return null;
                }

                var fragment = BinaryPrimitives.ReadUInt16BigEndian(packet[(offset + 2)..]);
                firstFragment = (fragment & 0xFFF8) == 0;
                nextHeader = packet[offset];
                offset += 8;
            }
            else if (nextHeader == 51)
            {
                if (packet.Length < offset + 2)
                {
                    return null;
                }

                var extensionLength = (packet[offset + 1] + 2) * 4;
                nextHeader = packet[offset];
                offset = checked(offset + extensionLength);
            }
            else
            {
                break;
            }

            if (offset > packet.Length)
            {
                return null;
            }
        }

        var protocol = ToProtocol(nextHeader);
        ReadPorts(
            firstFragment && offset <= packet.Length ? packet[offset..] : [],
            protocol,
            out var sourcePort,
            out var destinationPort);
        return new CapturedPacket(
            packetNumber,
            source,
            destination,
            protocol,
            sourcePort,
            destinationPort,
            capturedLength);
    }

    private static void ReadPorts(
        ReadOnlySpan<byte> payload,
        CapturedTransportProtocol protocol,
        out ushort? sourcePort,
        out ushort? destinationPort)
    {
        if (protocol is (CapturedTransportProtocol.Tcp or CapturedTransportProtocol.Udp)
            && payload.Length >= 4)
        {
            sourcePort = BinaryPrimitives.ReadUInt16BigEndian(payload);
            destinationPort = BinaryPrimitives.ReadUInt16BigEndian(payload[2..]);
            return;
        }

        sourcePort = null;
        destinationPort = null;
    }

    private static CapturedTransportProtocol ToProtocol(byte value)
    {
        return Enum.IsDefined(typeof(CapturedTransportProtocol), value)
            ? (CapturedTransportProtocol)value
            : CapturedTransportProtocol.Unknown;
    }

    private static void EnsureSection(bool sawSection)
    {
        if (!sawSection)
        {
            throw new PcapNgFormatException(
                "A PCAPNG data block appeared before its section header.");
        }
    }

    private static bool TryReadExactly(Stream stream, Span<byte> buffer)
    {
        var total = 0;
        while (total < buffer.Length)
        {
            var read = stream.Read(buffer[total..]);
            if (read == 0)
            {
                if (total == 0)
                {
                    return false;
                }

                throw new PcapNgFormatException("The PCAPNG stream is truncated.");
            }

            total += read;
        }

        return true;
    }

    private static void ReadExactly(Stream stream, Span<byte> buffer)
    {
        if (!TryReadExactly(stream, buffer))
        {
            throw new PcapNgFormatException("The PCAPNG stream is truncated.");
        }
    }
}
