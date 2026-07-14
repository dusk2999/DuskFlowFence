using System.Collections.Immutable;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.Principal;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;

namespace DuskFlowFence.Tests.Unit.Ipc;

[TestClass]
[SupportedOSPlatform("windows")]
public sealed class WindowsNamedPipeSecurityTests
{
    [TestMethod]
    public async Task PipeAcceptsCurrentUserAndVerifiesKernelProcessIdentity()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Windows named-pipe identity is Windows-only.");
        }

        using var identity = WindowsIdentity.GetCurrent();
        var userSid = identity.User
            ?? throw new InvalidOperationException("The current Windows identity has no SID.");
        var pipeName = $"DuskFlowFence.Tests.{Guid.NewGuid():N}";
        await using var server = WindowsNamedPipeSecurity.CreateServer(pipeName, userSid);
        await using var client = WindowsNamedPipeSecurity.CreateClient(pipeName);

        var wait = server.WaitForConnectionAsync();
        await client.ConnectAsync(5_000);
        await wait;

        var actual = WindowsNamedPipeSecurity.GetConnectedClientIdentity(server);
        var currentProcess = Process.GetCurrentProcess();
        var hello = new ClientHello(
            IpcProtocol.CurrentVersion,
            IpcProtocol.CurrentVersion,
            "test",
            Environment.ProcessId,
            currentProcess.SessionId,
            userSid.Value,
            IpcHandshake.CreateChallenge());

        Assert.AreEqual(Environment.ProcessId, actual.ProcessId);
        Assert.AreEqual(currentProcess.SessionId, actual.WindowsSessionId);
        Assert.AreEqual(userSid.Value, actual.UserSid);
        Assert.IsFalse(string.IsNullOrWhiteSpace(actual.AccountName));
        Assert.IsTrue(WindowsNamedPipeSecurity.MatchesHello(actual, hello));
    }

    [TestMethod]
    public void BroadSidCannotBeGrantedUiPipeAccess()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Windows named-pipe ACL is Windows-only.");
        }

        var world = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        Assert.ThrowsExactly<ArgumentException>(() =>
        {
            using var _ = WindowsNamedPipeSecurity.CreateServer(
                $"DuskFlowFence.Tests.{Guid.NewGuid():N}",
                world);
        });
    }

    [TestMethod]
    public void PreoccupiedPipeNamePreventsServiceFirstInstanceOwnership()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Windows named-pipe ownership is Windows-only.");
        }

        using var identity = WindowsIdentity.GetCurrent();
        var userSid = identity.User
            ?? throw new InvalidOperationException("The current Windows identity has no SID.");
        var pipeName = $"DuskFlowFence.Tests.{Guid.NewGuid():N}";
        using var preoccupied = new NamedPipeServerStream(
            pipeName,
            PipeDirection.InOut,
            1,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous);

        var exception = Assert.ThrowsExactly<NamedPipeServerOwnershipException>(() =>
        {
            using var _ = WindowsNamedPipeSecurity.CreateServer(pipeName, userSid);
        });

        Assert.IsTrue(exception.InnerException is IOException or UnauthorizedAccessException);
    }

    [TestMethod]
    public async Task ServiceConnectionSignsStatusAndCompletesLeaseOnlyAfterExitAck()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Windows named-pipe IPC is Windows-only.");
        }

        using var identity = WindowsIdentity.GetCurrent();
        var userSid = identity.User
            ?? throw new InvalidOperationException("The current Windows identity has no SID.");
        var pipeName = $"DuskFlowFence.Tests.{Guid.NewGuid():N}";
        await using var server = WindowsNamedPipeSecurity.CreateServer(pipeName, userSid);
        await using var client = WindowsNamedPipeSecurity.CreateClient(pipeName);
        var leaseManager = new ServiceLeaseManager(
            TimeProvider.System,
            TimeSpan.FromSeconds(8));
        var dispatcher = new StubDispatcher();
        var connection = new ServiceIpcConnection(
            leaseManager,
            dispatcher,
            TimeProvider.System,
            "1.0.0",
            TimeSpan.FromSeconds(2));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        var serverTask = ServeAsync();
        await client.ConnectAsync(5_000, timeout.Token);
        var challenge = IpcHandshake.CreateChallenge();
        using var currentProcess = Process.GetCurrentProcess();
        await IpcFraming.WriteAsync(
            client,
            new ClientHello(
                IpcProtocol.CurrentVersion,
                IpcProtocol.CurrentVersion,
                "1.0.0",
                Environment.ProcessId,
                currentProcess.SessionId,
                userSid.Value,
                challenge),
            timeout.Token);
        var helloRead = IpcFraming.ReadAsync<ServiceHello>(client, timeout.Token).AsTask();
        var firstCompleted = await Task.WhenAny(helloRead, serverTask);
        if (firstCompleted == serverTask)
        {
            await serverTask;
            Assert.Fail("The server ended before sending ServiceHello.");
        }

        var hello = await helloRead;
        Assert.AreEqual(challenge, hello.ClientChallenge);
        Assert.IsTrue(hello.AppIdentityVerified);

        await IpcFraming.WriteAsync(
            client,
            CreateCommand(ClientCommandKind.Heartbeat, 1, hello),
            timeout.Token);
        var heartbeat = await IpcFraming.ReadAsync<ServiceMessage>(client, timeout.Token);
        Assert.IsNotNull(heartbeat.Status);
        using (var verifier = new StatusSnapshotSigner(
                   Convert.FromBase64String(hello.StatusSigningKey)))
        {
            Assert.IsTrue(verifier.Verify(heartbeat.Status));
        }

        await IpcFraming.WriteAsync(
            client,
            CreateCommand(ClientCommandKind.ExitAndRestore, 2, hello),
            timeout.Token);
        var exit = await IpcFraming.ReadAsync<ServiceMessage>(client, timeout.Token);
        Assert.AreEqual(CommandResultCode.Accepted, exit.CommandResult!.Code);
        await serverTask;
        Assert.IsNull(leaseManager.GetCurrent());
        return;

        async Task ServeAsync()
        {
            await server.WaitForConnectionAsync(timeout.Token);
            var actual = WindowsNamedPipeSecurity.GetConnectedClientIdentity(server);
            await connection.RunAsync(
                server,
                actual,
                appIdentityVerified: true,
                appIdentityReasonCode: "test-verified",
                timeout.Token);
        }
    }

    private static ClientCommand CreateCommand(
        ClientCommandKind kind,
        long sequence,
        ServiceHello hello)
    {
        return new ClientCommand(
            Guid.NewGuid(),
            hello.LeaseId,
            sequence,
            ExpectedStatusSequence: sequence - 1,
            hello.SessionNonce,
            kind,
            OutageId: null,
            RiskConfirmed: false,
            DateTimeOffset.UtcNow);
    }

    private sealed class StubDispatcher : IServiceIpcDispatcher
    {
        public ValueTask<IpcDispatchResult> DispatchAsync(
            ClientCommand command,
            CancellationToken cancellationToken)
        {
            return ValueTask.FromResult(new IpcDispatchResult(
                CommandResultCode.Accepted,
                "accepted",
                new StatusSnapshot
                {
                    ServiceInstanceId = Guid.Parse("3238a476-00c8-4d55-9381-c65037e01910"),
                    LeaseId = Guid.Empty,
                    Sequence = command.CommandSequence,
                    Generation = command.CommandSequence,
                    CreatedAt = DateTimeOffset.UtcNow,
                    State = ProtectionState.Idle,
                    PrimaryReason = PolicyReasonCode.NoActiveProtectionSession,
                    Reasons = [PolicyReasonCode.NoActiveProtectionSession],
                    Interfaces = ImmutableArray<InterfaceStatus>.Empty,
                    V2rayNStatus = V2rayNRuntimeStatus.NotRunning,
                    NodeHealth = ProxyNodeHealth.Unknown,
                    DnsMode = "baseline",
                    Ipv6Egress = "baseline",
                }));
        }
    }
}
