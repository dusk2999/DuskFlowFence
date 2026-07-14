using DuskFlowFence.V2rayN.Abstractions.Supervision;

namespace DuskFlowFence.Tests.Unit.Supervision;

[TestClass]
public sealed class CoreApprovalWireCodecTests
{
    [TestMethod]
    public async Task AuthenticatedFrameRoundTrips()
    {
        var key = Enumerable.Range(0, 32).Select(static value => (byte)value).ToArray();
        var expected = CreateRequest();
        await using var stream = new MemoryStream();

        await CoreApprovalWireCodec.WriteAsync(stream, expected, key, CancellationToken.None).ConfigureAwait(false);
        stream.Position = 0;
        var actual = await CoreApprovalWireCodec.ReadAsync<CoreLaunchRequest>(
            stream,
            key,
            CancellationToken.None).ConfigureAwait(false);

        Assert.AreEqual(expected, actual);
    }

    [TestMethod]
    public async Task PayloadTamperingIsRejectedBeforeJsonIsUsed()
    {
        var key = Enumerable.Range(0, 32).Select(static value => (byte)value).ToArray();
        await using var original = new MemoryStream();
        await CoreApprovalWireCodec.WriteAsync(
            original,
            CreateRequest(),
            key,
            CancellationToken.None).ConfigureAwait(false);
        var bytes = original.ToArray();
        bytes[sizeof(int) + 5] ^= 0x01;
        await using var tampered = new MemoryStream(bytes);

        var exception = await Assert.ThrowsAsync<CoreSupervisionException>(
            () => CoreApprovalWireCodec.ReadAsync<CoreLaunchRequest>(
                tampered,
                key,
                CancellationToken.None)).ConfigureAwait(false);
        Assert.AreEqual("invalid_protocol_mac", exception.ErrorCode);
    }

    private static CoreLaunchRequest CreateRequest()
    {
        return new CoreLaunchRequest(
            CoreSupervisionProtocol.Version,
            new string('A', 64),
            42,
            CoreSupervisionProtocol.SupportedV2rayNVersion,
            SupervisedCoreKind.Xray,
            @"C:\generated\config.json",
            new string('B', 64),
            new CoreProcessIdentity(123, 100, @"C:\bin\xray.exe", "S-1-5-21-1"),
            DateTimeOffset.Parse("2026-07-13T12:00:00Z", System.Globalization.CultureInfo.InvariantCulture));
    }
}
