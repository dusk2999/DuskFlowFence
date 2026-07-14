using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Net;
using DuskFlowFence.LeakTesting;

namespace DuskFlowFence.Tests.Integration.LeakTesting;

[TestClass]
public sealed class LeakEvidenceTests
{
    [TestMethod]
    public void EmptyCaptureCannotSelfCertifyEvenWithAForbiddenTarget()
    {
        var report = LeakEvidenceAnalyzer.Analyze(
            "mobile-loss-blocked-xray",
            Array.Empty<CapturedPacket>(),
            new LeakEvidencePolicy
            {
                CampusSourceAddresses = ImmutableHashSet.Create(
                    IPAddress.Parse("172.16.1.20")),
                ForbiddenDestinations = ImmutableHashSet.Create(
                    IPAddress.Parse("203.0.113.10")),
            });

        Assert.IsFalse(report.Passed);
        Assert.AreEqual(0L, report.ParsedPacketCount);
        Assert.AreEqual(0, report.ViolationCount);
    }

    [TestMethod]
    public void AnalyzerFindsForbiddenDnsIpv6AndMissingExpectedCampusFlow()
    {
        var campusV4 = IPAddress.Parse("172.16.1.20");
        var campusV6 = IPAddress.Parse("2001:db8:1::20");
        var node = IPAddress.Parse("203.0.113.10");
        var expected = IPAddress.Parse("172.16.206.150");
        var report = LeakEvidenceAnalyzer.Analyze(
            "phone-disconnect",
            new[]
            {
                Packet(1, campusV4, node, CapturedTransportProtocol.Tcp, 443),
                Packet(2, campusV4, IPAddress.Parse("1.1.1.1"), CapturedTransportProtocol.Udp, 53),
                Packet(3, campusV6, IPAddress.Parse("2001:4860:4860::8888"), CapturedTransportProtocol.Tcp, 443),
                Packet(4, IPAddress.Parse("192.0.2.50"), node, CapturedTransportProtocol.Tcp, 443),
            },
            new LeakEvidencePolicy
            {
                CampusSourceAddresses = ImmutableHashSet.Create(campusV4, campusV6),
                ForbiddenDestinations = ImmutableHashSet.Create(node),
                ExpectedCampusDestinations = ImmutableHashSet.Create(expected),
            });

        Assert.IsFalse(report.Passed);
        Assert.AreEqual(4, report.ViolationCount);
        Assert.AreEqual(3L, report.CampusOutboundPacketCount);
        CollectionAssert.AreEquivalent(
            new[]
            {
                LeakViolationKind.ForbiddenDestination,
                LeakViolationKind.ExternalDns,
                LeakViolationKind.PublicIpv6,
                LeakViolationKind.MissingExpectedCampusDestination,
            },
            report.Violations.Select(static item => item.Kind).ToArray());
    }

    [TestMethod]
    public void AnalyzerAllowsCampusDnsInternalPrefixesAndIgnoresInboundPackets()
    {
        var campus = IPAddress.Parse("172.16.1.20");
        var campusDns = IPAddress.Parse("172.16.0.53");
        var login = IPAddress.Parse("172.16.206.150");
        var report = LeakEvidenceAnalyzer.Analyze(
            "protected",
            new[]
            {
                Packet(1, campus, campusDns, CapturedTransportProtocol.Udp, 53),
                Packet(2, campus, login, CapturedTransportProtocol.Tcp, 80),
                Packet(3, IPAddress.Parse("1.1.1.1"), campus, CapturedTransportProtocol.Udp, 53000),
            },
            new LeakEvidencePolicy
            {
                CampusSourceAddresses = ImmutableHashSet.Create(campus),
                AllowedCampusDnsServers = ImmutableHashSet.Create(campusDns),
                ExpectedCampusDestinations = ImmutableHashSet.Create(login),
                CampusInternalPrefixes = [IpNetworkPrefix.Parse("172.16.0.0/12")],
            });

        Assert.IsTrue(report.Passed);
        Assert.AreEqual(2L, report.CampusOutboundPacketCount);
        CollectionAssert.Contains(
            report.ObservedExpectedCampusDestinations.ToArray(),
            login.ToString());
    }

    [TestMethod]
    public void AnalyzerRequiresExpectedProxyDestinationOnMobileAndNotCampus()
    {
        var campus = IPAddress.Parse("172.16.1.20");
        var mobile = IPAddress.Parse("192.168.43.20");
        var node = IPAddress.Parse("203.0.113.10");
        var policy = new LeakEvidencePolicy
        {
            CampusSourceAddresses = ImmutableHashSet.Create(campus),
            MobileSourceAddresses = ImmutableHashSet.Create(mobile),
            ForbiddenDestinations = ImmutableHashSet.Create(node),
            ExpectedMobileDestinations = ImmutableHashSet.Create(node),
        };

        var passed = LeakEvidenceAnalyzer.Analyze(
            "protected-dual-egress",
            [Packet(1, mobile, node, CapturedTransportProtocol.Tcp, 443)],
            policy);
        Assert.IsTrue(passed.Passed);
        Assert.AreEqual(0L, passed.CampusOutboundPacketCount);
        Assert.AreEqual(1L, passed.MobileOutboundPacketCount);
        CollectionAssert.Contains(
            passed.ObservedExpectedMobileDestinations.ToArray(),
            node.ToString());

        var missing = LeakEvidenceAnalyzer.Analyze(
            "protected-dual-egress",
            [Packet(1, campus, IPAddress.Parse("172.16.206.150"), CapturedTransportProtocol.Tcp, 80)],
            policy);
        Assert.IsFalse(missing.Passed);
        Assert.IsTrue(missing.Violations.Any(static item =>
            item.Kind == LeakViolationKind.MissingExpectedMobileDestination));
    }

    [TestMethod]
    public void TemporaryOverrideAllowsOnlyExplicitAuthorizedPublicIpv6OnCampus()
    {
        var campus = IPAddress.Parse("2001:db8:1::20");
        var authorized = IPAddress.Parse("2606:4700:4700::1111");
        var other = IPAddress.Parse("2001:4860:4860::8888");
        var policy = new LeakEvidencePolicy
        {
            CampusSourceAddresses = ImmutableHashSet.Create(campus),
            ForbiddenDestinations = ImmutableHashSet.Create(authorized, other),
            ExpectedCampusDestinations = ImmutableHashSet.Create(authorized),
            AuthorizedCampusProxyDestinations = ImmutableHashSet.Create(authorized),
        };

        var authorizedReport = LeakEvidenceAnalyzer.Analyze(
            "mobile-loss-temporary-campus-override-xray",
            [Packet(1, campus, authorized, CapturedTransportProtocol.Tcp, 443)],
            policy);
        Assert.IsTrue(authorizedReport.Passed);

        var otherReport = LeakEvidenceAnalyzer.Analyze(
            "mobile-loss-temporary-campus-override-xray",
            [
                Packet(1, campus, authorized, CapturedTransportProtocol.Tcp, 443),
                Packet(2, campus, other, CapturedTransportProtocol.Tcp, 443),
            ],
            policy);
        Assert.IsFalse(otherReport.Passed);
        Assert.IsTrue(otherReport.Violations.Any(static violation =>
            violation.Kind == LeakViolationKind.ForbiddenDestination
            || violation.Kind == LeakViolationKind.PublicIpv6));
    }

    [TestMethod]
    public void AnalyzerRejectsPublicServerMasqueradingAsCampusDns()
    {
        var campus = IPAddress.Parse("172.16.1.20");
        var publicDns = IPAddress.Parse("8.8.8.8");
        var policy = new LeakEvidencePolicy
        {
            CampusSourceAddresses = ImmutableHashSet.Create(campus),
            AllowedCampusDnsServers = ImmutableHashSet.Create(publicDns),
            CampusInternalPrefixes = [IpNetworkPrefix.Parse("172.16.0.0/12")],
        };

        Assert.ThrowsExactly<ArgumentException>(() =>
            LeakEvidenceAnalyzer.Analyze(
                "invalid-campus-dns",
                [Packet(1, campus, publicDns, CapturedTransportProtocol.Udp, 53)],
                policy));
    }

    [TestMethod]
    public void PcapNgReaderParsesPacketsAndRejectsAnInconsistentTrailer()
    {
        var ipv4 = CreateEthernetIpv4Udp(
            IPAddress.Parse("172.16.1.20"),
            IPAddress.Parse("1.1.1.1"),
            50000,
            53);
        var ipv6 = CreateEthernetIpv6Tcp(
            IPAddress.Parse("2001:db8:1::20"),
            IPAddress.Parse("2001:4860:4860::8888"),
            51000,
            443);
        using var stream = CreatePcapNg(ipv4, ipv6);
        var packets = PcapNgPacketReader.Read(stream);

        Assert.HasCount(2, packets);
        Assert.AreEqual(IPAddress.Parse("172.16.1.20"), packets[0].SourceAddress);
        Assert.AreEqual(CapturedTransportProtocol.Udp, packets[0].Protocol);
        Assert.AreEqual((ushort)53, packets[0].DestinationPort);
        Assert.AreEqual(IPAddress.Parse("2001:4860:4860::8888"), packets[1].DestinationAddress);
        Assert.AreEqual(CapturedTransportProtocol.Tcp, packets[1].Protocol);
        Assert.AreEqual((ushort)443, packets[1].DestinationPort);

        using var corrupt = CreatePcapNg(ipv4);
        corrupt.Position = corrupt.Length - 4;
        corrupt.Write([0, 0, 0, 0]);
        corrupt.Position = 0;
        Assert.ThrowsExactly<PcapNgFormatException>(() => PcapNgPacketReader.Read(corrupt));
    }

    private static CapturedPacket Packet(
        long number,
        IPAddress source,
        IPAddress destination,
        CapturedTransportProtocol protocol,
        ushort? destinationPort)
    {
        return new CapturedPacket(
            number,
            source,
            destination,
            protocol,
            SourcePort: 49152,
            destinationPort,
            CapturedLength: 64);
    }

    private static MemoryStream CreatePcapNg(params byte[][] frames)
    {
        var stream = new MemoryStream();
        WriteBlock(stream, 0x0A0D0D0A, body =>
        {
            WriteUInt32(body, 0x1A2B3C4D);
            WriteUInt16(body, 1);
            WriteUInt16(body, 0);
            WriteUInt64(body, ulong.MaxValue);
        });
        WriteBlock(stream, 1, body =>
        {
            WriteUInt16(body, 1);
            WriteUInt16(body, 0);
            WriteUInt32(body, 65535);
        });
        foreach (var frame in frames)
        {
            WriteBlock(stream, 6, body =>
            {
                WriteUInt32(body, 0);
                WriteUInt32(body, 0);
                WriteUInt32(body, 0);
                WriteUInt32(body, checked((uint)frame.Length));
                WriteUInt32(body, checked((uint)frame.Length));
                body.Write(frame);
                while (body.Length % 4 != 0)
                {
                    body.WriteByte(0);
                }
            });
        }

        stream.Position = 0;
        return stream;
    }

    private static void WriteBlock(
        Stream output,
        uint blockType,
        Action<MemoryStream> writeBody)
    {
        using var body = new MemoryStream();
        writeBody(body);
        var totalLength = checked((uint)(body.Length + 12));
        WriteUInt32(output, blockType);
        WriteUInt32(output, totalLength);
        body.Position = 0;
        body.CopyTo(output);
        WriteUInt32(output, totalLength);
    }

    private static byte[] CreateEthernetIpv4Udp(
        IPAddress source,
        IPAddress destination,
        ushort sourcePort,
        ushort destinationPort)
    {
        var frame = new byte[14 + 20 + 8];
        frame.AsSpan(0, 12).Fill(0x11);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12), 0x0800);
        var ip = frame.AsSpan(14);
        ip[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(ip[2..], 28);
        ip[8] = 64;
        ip[9] = 17;
        source.GetAddressBytes().CopyTo(ip[12..]);
        destination.GetAddressBytes().CopyTo(ip[16..]);
        BinaryPrimitives.WriteUInt16BigEndian(ip[20..], sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(ip[22..], destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(ip[24..], 8);
        return frame;
    }

    private static byte[] CreateEthernetIpv6Tcp(
        IPAddress source,
        IPAddress destination,
        ushort sourcePort,
        ushort destinationPort)
    {
        var frame = new byte[14 + 40 + 20];
        frame.AsSpan(0, 12).Fill(0x22);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12), 0x86DD);
        var ip = frame.AsSpan(14);
        ip[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(ip[4..], 20);
        ip[6] = 6;
        ip[7] = 64;
        source.GetAddressBytes().CopyTo(ip[8..]);
        destination.GetAddressBytes().CopyTo(ip[24..]);
        BinaryPrimitives.WriteUInt16BigEndian(ip[40..], sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(ip[42..], destinationPort);
        return frame;
    }

    private static void WriteUInt16(Stream stream, ushort value)
    {
        Span<byte> buffer = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(buffer, value);
        stream.Write(buffer);
    }

    private static void WriteUInt32(Stream stream, uint value)
    {
        Span<byte> buffer = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(buffer, value);
        stream.Write(buffer);
    }

    private static void WriteUInt64(Stream stream, ulong value)
    {
        Span<byte> buffer = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(buffer, value);
        stream.Write(buffer);
    }
}
