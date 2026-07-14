using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Security.Cryptography;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;

namespace DuskFlowFence.Tests.Unit.Ipc;

[TestClass]
public sealed class IpcProtocolTests
{
    [TestMethod]
    public async Task FrameRoundTripPreservesCommandWithoutPolymorphicInput()
    {
        var command = new ClientCommand(
            Guid.NewGuid(),
            Guid.NewGuid(),
            1,
            42,
            IpcHandshake.CreateSessionNonce(),
            ClientCommandKind.AuthorizeCampusForCurrentOutage,
            new OutageId(7),
            RiskConfirmed: true,
            DateTimeOffset.UtcNow);
        await using var stream = new MemoryStream();

        await IpcFraming.WriteAsync(stream, command);
        stream.Position = 0;
        var restored = await IpcFraming.ReadAsync<ClientCommand>(stream);

        Assert.AreEqual(command, restored);
    }

    [TestMethod]
    public async Task OversizedFrameIsRejectedBeforeAllocation()
    {
        var header = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(
            header,
            IpcProtocol.MaximumMessageBytes + 1);
        await using var stream = new MemoryStream(header);

        await Assert.ThrowsExactlyAsync<IpcProtocolException>(async () =>
        {
            _ = await IpcFraming.ReadAsync<ClientHello>(stream);
        });
    }

    [TestMethod]
    public async Task UnknownJsonMemberIsRejected()
    {
        var challenge = IpcHandshake.CreateChallenge();
        var payload = $"{{\"minimumProtocolVersion\":1,\"maximumProtocolVersion\":1,\"appVersion\":\"1.0\",\"processId\":1,\"windowsSessionId\":1,\"userSid\":\"S-1-5-21-1\",\"clientChallenge\":\"{challenge}\",\"unexpected\":true}}";
        var bytes = System.Text.Encoding.UTF8.GetBytes(payload);
        var frame = new byte[sizeof(int) + bytes.Length];
        BinaryPrimitives.WriteInt32BigEndian(frame, bytes.Length);
        bytes.CopyTo(frame, sizeof(int));
        await using var stream = new MemoryStream(frame);

        await Assert.ThrowsExactlyAsync<IpcProtocolException>(async () =>
        {
            _ = await IpcFraming.ReadAsync<ClientHello>(stream);
        });
    }

    [TestMethod]
    public void SignedStatusRejectsAnyPayloadChange()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        using var signer = new StatusSnapshotSigner(key);
        var original = CreateStatus();
        var signed = signer.Sign(original);
        var tampered = signed with
        {
            Payload = original with { IsHighRisk = true },
        };

        Assert.IsTrue(signer.Verify(signed));
        Assert.IsFalse(signer.Verify(tampered));
    }

    [TestMethod]
    public void ServiceHelloNeverPrintsSigningKey()
    {
        var hello = new ServiceHello
        {
            ProtocolVersion = 1,
            ServiceVersion = "1.0.0",
            LeaseId = Guid.NewGuid(),
            StatusSigningKey = "secret-signing-key",
            SessionNonce = "secret-session-nonce",
            ClientChallenge = "secret-client-challenge",
            AppIdentityVerified = true,
            AppIdentityReasonCode = "verified",
            HeartbeatInterval = IpcLeasePolicy.HeartbeatInterval,
            LeaseTimeout = TimeSpan.FromSeconds(8),
        };

        var text = hello.ToString();

        Assert.DoesNotContain("secret-signing-key", text, StringComparison.Ordinal);
        Assert.DoesNotContain("secret-session-nonce", text, StringComparison.Ordinal);
        Assert.DoesNotContain("secret-client-challenge", text, StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", text, StringComparison.Ordinal);
    }

    [TestMethod]
    public void LeasePolicyAcceptsProductionDefaultsAndRejectsHeartbeatDrift()
    {
        var hello = new ServiceHello
        {
            ProtocolVersion = IpcProtocol.CurrentVersion,
            ServiceVersion = "1.0.0",
            LeaseId = Guid.NewGuid(),
            StatusSigningKey = "unused",
            SessionNonce = "unused",
            ClientChallenge = "unused",
            AppIdentityVerified = true,
            AppIdentityReasonCode = "verified",
            HeartbeatInterval = IpcLeasePolicy.HeartbeatInterval,
            LeaseTimeout = IpcLeasePolicy.ServiceLeaseTimeout,
        };

        Assert.IsTrue(IpcLeasePolicy.Accepts(hello));
        Assert.IsFalse(IpcLeasePolicy.Accepts(hello with
        {
            HeartbeatInterval = IpcLeasePolicy.HeartbeatInterval
                + TimeSpan.FromSeconds(1),
        }));
        Assert.IsFalse(IpcLeasePolicy.Accepts(hello with
        {
            LeaseTimeout = IpcLeasePolicy.MinimumAcceptedLeaseTimeout
                - TimeSpan.FromMilliseconds(1),
        }));
    }

    [TestMethod]
    public void HandshakeRejectsProtocolDowngradeAndMalformedChallenge()
    {
        var valid = new ClientHello(
            IpcProtocol.CurrentVersion,
            IpcProtocol.CurrentVersion,
            "1.0.0",
            123,
            1,
            "S-1-5-21-1",
            IpcHandshake.CreateChallenge());

        Assert.IsTrue(IpcHandshake.Validate(valid).IsAccepted);
        Assert.AreEqual(
            HandshakeValidationCode.ProtocolMismatch,
            IpcHandshake.Validate(valid with
            {
                MinimumProtocolVersion = IpcProtocol.CurrentVersion + 1,
                MaximumProtocolVersion = IpcProtocol.CurrentVersion + 1,
            }).Code);
        Assert.AreEqual(
            HandshakeValidationCode.InvalidChallenge,
            IpcHandshake.Validate(valid with { ClientChallenge = "short" }).Code);
    }

    [TestMethod]
    public void SessionEnvelopeRejectsReplayWrongLeaseAndWrongNonce()
    {
        var leaseId = Guid.NewGuid();
        var nonce = IpcHandshake.CreateSessionNonce();
        using var validator = new SessionCommandValidator(leaseId, nonce);
        var command = new ClientCommand(
            Guid.NewGuid(),
            leaseId,
            1,
            0,
            nonce,
            ClientCommandKind.GetStatus,
            OutageId: null,
            RiskConfirmed: false,
            DateTimeOffset.UtcNow);

        Assert.AreEqual(
            CommandEnvelopeValidationCode.Accepted,
            validator.ValidateAndConsume(command));
        Assert.AreEqual(
            CommandEnvelopeValidationCode.InvalidSequence,
            validator.ValidateAndConsume(command));
        Assert.AreEqual(
            CommandEnvelopeValidationCode.InvalidLease,
            validator.ValidateAndConsume(command with
            {
                RequestId = Guid.NewGuid(),
                LeaseId = Guid.NewGuid(),
                CommandSequence = 2,
            }));
        Assert.AreEqual(
            CommandEnvelopeValidationCode.InvalidSessionNonce,
            validator.ValidateAndConsume(command with
            {
                RequestId = Guid.NewGuid(),
                CommandSequence = 2,
                SessionNonce = IpcHandshake.CreateSessionNonce(),
            }));
    }

    private static StatusSnapshot CreateStatus()
    {
        return new StatusSnapshot
        {
            ServiceInstanceId = Guid.NewGuid(),
            LeaseId = Guid.NewGuid(),
            Sequence = 1,
            Generation = 2,
            CreatedAt = DateTimeOffset.UtcNow,
            State = ProtectionState.Protected,
            PrimaryReason = PolicyReasonCode.ProtectedWithDualEgress,
            Reasons = [PolicyReasonCode.ProtectedWithDualEgress],
            Interfaces = ImmutableArray<InterfaceStatus>.Empty,
            V2rayNStatus = V2rayNRuntimeStatus.Ready,
            NodeHealth = ProxyNodeHealth.Healthy,
            DnsMode = "mobile-doh",
            Ipv6Egress = "mobile",
            IsHighRisk = false,
        };
    }
}
