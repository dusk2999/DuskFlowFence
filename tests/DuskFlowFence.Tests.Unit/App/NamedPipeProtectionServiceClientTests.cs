using System.IO.Pipes;
using System.Security.Cryptography;
using DuskFlowFence.App.Core;
using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;

namespace DuskFlowFence.Tests.Unit.App;

[TestClass]
public sealed class NamedPipeProtectionServiceClientTests
{
    [TestMethod]
    public async Task HandshakeUsesRealIdentityEnvelopeAndCommandsAreMonotonic()
    {
        var pipeName = $"DuskFlowFence.AppTest.{Guid.NewGuid():N}";
        var signingKey = RandomNumberGenerator.GetBytes(32);
        var leaseId = Guid.NewGuid();
        await using var server = CreateServer(pipeName);
        var serverTask = Task.Run(async () =>
        {
            await server.WaitForConnectionAsync();
            var hello = await IpcFraming.ReadAsync<ClientHello>(server);
            Assert.AreEqual(7301, hello.ProcessId);
            Assert.AreEqual(9, hello.WindowsSessionId);
            Assert.AreEqual("S-1-5-21-123", hello.UserSid);
            await IpcFraming.WriteAsync(
                server,
                CreateServiceHello(hello, leaseId, signingKey));

            var first = await IpcFraming.ReadAsync<ClientCommand>(server);
            Assert.AreEqual(1L, first.CommandSequence);
            Assert.AreEqual(ClientCommandKind.GetStatus, first.Kind);
            await WriteAcceptedResultAsync(server, first, status: null);

            var second = await IpcFraming.ReadAsync<ClientCommand>(server);
            Assert.AreEqual(2L, second.CommandSequence);
            Assert.AreEqual(ClientCommandKind.SaveSettings, second.Kind);
            Assert.AreEqual(8L, second.ExpectedSettingsRevision);
            Assert.IsNotNull(second.Settings);
            Assert.AreEqual("aygxy", second.Settings.CampusSsids[0]);
            await WriteAcceptedResultAsync(server, second, status: null);
        });
        await using var client = new NamedPipeProtectionServiceClient(
            new FixedIdentitySource(),
            new FixedServerIdentityVerifier(),
            pipeName);

        await client.ConnectAsync();
        var firstResult = await client.SendCommandAsync(ClientCommandKind.GetStatus);
        var secondResult = await client.SendCommandAsync(
            ClientCommandKind.SaveSettings,
            settings: AppTestData.ReadySettings(),
            expectedSettingsRevision: 8);

        Assert.AreEqual(CommandResultCode.Accepted, firstResult.Code);
        Assert.AreEqual(CommandResultCode.Accepted, secondResult.Code);
        await serverTask;
    }

    [TestMethod]
    public async Task ValidSignedSnapshotIsPublishedAndDisconnectClearsIt()
    {
        var pipeName = $"DuskFlowFence.AppTest.{Guid.NewGuid():N}";
        var key = RandomNumberGenerator.GetBytes(32);
        var leaseId = Guid.NewGuid();
        await using var server = CreateServer(pipeName);
        var serverTask = Task.Run(async () =>
        {
            await server.WaitForConnectionAsync();
            var hello = await IpcFraming.ReadAsync<ClientHello>(server);
            await IpcFraming.WriteAsync(server, CreateServiceHello(hello, leaseId, key));
            using var signer = new StatusSnapshotSigner(key);
            var snapshot = AppTestData.ReadyStatus(leaseId);
            await IpcFraming.WriteAsync(server, new ServiceMessage(
                Guid.NewGuid(),
                ServiceMessageKind.StatusUpdated,
                CorrelationId: null,
                CommandResult: null,
                signer.Sign(snapshot),
                DateTimeOffset.UtcNow));
            await Task.Delay(100);
            server.Disconnect();
        });
        await using var client = new NamedPipeProtectionServiceClient(
            new FixedIdentitySource(),
            new FixedServerIdentityVerifier(),
            pipeName);
        var statusCompletion = new TaskCompletionSource<StatusSnapshot>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        client.StatusReceived += (_, update) =>
            statusCompletion.TrySetResult(update.Snapshot);

        await client.ConnectAsync();
        var status = await statusCompletion.Task.WaitAsync(TimeSpan.FromSeconds(3));

        Assert.AreEqual(ProtectionState.Protected, status.State);
        Assert.AreSame(status, client.LastVerifiedStatus);
        await serverTask;
        await WaitForStateAsync(client, ServiceConnectionState.Disconnected);
        Assert.IsNull(client.LastVerifiedStatus);
    }

    [TestMethod]
    public async Task InvalidEchoChallengeRejectsHandshakeAsUntrusted()
    {
        var pipeName = $"DuskFlowFence.AppTest.{Guid.NewGuid():N}";
        var key = RandomNumberGenerator.GetBytes(32);
        await using var server = CreateServer(pipeName);
        var serverTask = Task.Run(async () =>
        {
            await server.WaitForConnectionAsync();
            var hello = await IpcFraming.ReadAsync<ClientHello>(server);
            var response = CreateServiceHello(hello, Guid.NewGuid(), key) with
            {
                ClientChallenge = IpcHandshake.CreateChallenge(),
            };
            await IpcFraming.WriteAsync(server, response);
        });
        await using var client = new NamedPipeProtectionServiceClient(
            new FixedIdentitySource(),
            new FixedServerIdentityVerifier(),
            pipeName);

        var exception = await Assert.ThrowsExactlyAsync<ServiceTrustException>(async () =>
        {
            await client.ConnectAsync();
        });

        Assert.AreEqual("ipc.challenge.mismatch", exception.ReasonCode);
        Assert.AreEqual(ServiceConnectionState.Untrusted, client.ConnectionState);
        Assert.IsNull(client.LastVerifiedStatus);
        await serverTask;
    }

    [TestMethod]
    public async Task InvalidStatusSignatureImmediatelyDowngradesAndHidesProtection()
    {
        var pipeName = $"DuskFlowFence.AppTest.{Guid.NewGuid():N}";
        var key = RandomNumberGenerator.GetBytes(32);
        var leaseId = Guid.NewGuid();
        await using var server = CreateServer(pipeName);
        var serverTask = Task.Run(async () =>
        {
            await server.WaitForConnectionAsync();
            var hello = await IpcFraming.ReadAsync<ClientHello>(server);
            await IpcFraming.WriteAsync(server, CreateServiceHello(hello, leaseId, key));
            await IpcFraming.WriteAsync(server, new ServiceMessage(
                Guid.NewGuid(),
                ServiceMessageKind.StatusUpdated,
                CorrelationId: null,
                CommandResult: null,
                new SignedStatusSnapshot(
                    AppTestData.ReadyStatus(leaseId),
                    Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))),
                DateTimeOffset.UtcNow));
            await Task.Delay(100);
        });
        await using var client = new NamedPipeProtectionServiceClient(
            new FixedIdentitySource(),
            new FixedServerIdentityVerifier(),
            pipeName);

        await client.ConnectAsync();
        await WaitForStateAsync(client, ServiceConnectionState.Untrusted);

        Assert.IsNull(client.LastVerifiedStatus);
        await serverTask;
    }

    [TestMethod]
    public async Task RejectedKernelServerIdentitySendsNoClientHello()
    {
        var pipeName = $"DuskFlowFence.AppTest.{Guid.NewGuid():N}";
        await using var server = CreateServer(pipeName);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var waitForConnection = server.WaitForConnectionAsync(timeout.Token);
        await using var client = new NamedPipeProtectionServiceClient(
            new FixedIdentitySource(),
            new FixedServerIdentityVerifier(
                verified: false,
                "ipc.server-identity.token-sid-mismatch"),
            pipeName);

        var exception = await Assert.ThrowsExactlyAsync<ServiceTrustException>(async () =>
        {
            await client.ConnectAsync(timeout.Token);
        });

        Assert.AreEqual(
            "ipc.server-identity.token-sid-mismatch",
            exception.ReasonCode);
        Assert.AreEqual(ServiceConnectionState.Untrusted, client.ConnectionState);
        await waitForConnection;
        var buffer = new byte[1];
        Assert.AreEqual(0, await server.ReadAsync(buffer, timeout.Token));
    }

    private static NamedPipeServerStream CreateServer(string pipeName) => new(
        pipeName,
        PipeDirection.InOut,
        1,
        PipeTransmissionMode.Byte,
        PipeOptions.Asynchronous);

    private static ServiceHello CreateServiceHello(
        ClientHello clientHello,
        Guid leaseId,
        byte[] signingKey) => new()
        {
            ProtocolVersion = IpcProtocol.CurrentVersion,
            ServiceVersion = "1.0.0",
            LeaseId = leaseId,
            StatusSigningKey = Convert.ToBase64String(signingKey),
            SessionNonce = IpcHandshake.CreateSessionNonce(),
            ClientChallenge = clientHello.ClientChallenge,
            AppIdentityVerified = true,
            AppIdentityReasonCode = "app.identity.verified",
            HeartbeatInterval = IpcLeasePolicy.HeartbeatInterval,
            LeaseTimeout = TimeSpan.FromSeconds(8),
        };

    private static ValueTask WriteAcceptedResultAsync(
        Stream server,
        ClientCommand command,
        SignedStatusSnapshot? status)
    {
        return IpcFraming.WriteAsync(server, new ServiceMessage(
            Guid.NewGuid(),
            ServiceMessageKind.CommandResult,
            command.RequestId,
            new CommandResult(
                command.RequestId,
                CommandResultCode.Accepted,
                "accepted",
                command.ExpectedStatusSequence),
            status,
            DateTimeOffset.UtcNow));
    }

    private static async Task WaitForStateAsync(
        NamedPipeProtectionServiceClient client,
        ServiceConnectionState expected)
    {
        var deadline = DateTimeOffset.UtcNow.AddSeconds(3);
        while (client.ConnectionState != expected && DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(20);
        }

        Assert.AreEqual(expected, client.ConnectionState);
    }

    private sealed class FixedIdentitySource : IClientProcessIdentitySource
    {
        public ClientProcessIdentity GetCurrent() => new(
            "1.0.0",
            7301,
            9,
            "S-1-5-21-123");
    }

    private sealed class FixedServerIdentityVerifier(
        bool verified = true,
        string reasonCode = "ipc.server-identity.test-verified") :
        IServicePipeServerIdentityVerifier
    {
        public ValueTask<ServicePipeServerIdentityVerificationResult> VerifyAsync(
            NamedPipeClientStream pipe,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Assert.IsTrue(pipe.IsConnected);
            return ValueTask.FromResult(
                new ServicePipeServerIdentityVerificationResult(
                    verified,
                    reasonCode));
        }
    }
}
