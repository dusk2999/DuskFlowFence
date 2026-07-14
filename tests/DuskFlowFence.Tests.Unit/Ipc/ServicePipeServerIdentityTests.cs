using System.IO.Pipes;
using System.Runtime.Versioning;
using DuskFlowFence.Ipc;

namespace DuskFlowFence.Tests.Unit.Ipc;

[TestClass]
[SupportedOSPlatform("windows")]
public sealed class ServicePipeServerIdentityTests
{
    private static readonly string ExpectedServicePath = Path.GetFullPath(
        Path.Combine(Path.GetTempPath(), "DuskFlowFence.Service.exe"));

    [TestMethod]
    public void ValidScmAuthorityAcceptsExplicitTokenAccessDenied()
    {
        var evidence = CreateValidEvidence() with
        {
            TokenIdentityState = WindowsProcessTokenIdentityState.AccessDenied,
            TokenUserSid = null,
            TokenSessionId = null,
        };

        var result = ServicePipeServerIdentityPolicy.Evaluate(
            evidence,
            ExpectedServicePath);

        Assert.IsTrue(result.Verified);
        Assert.AreEqual("ipc.server-identity.verified", result.ReasonCode);
    }

    [TestMethod]
    public void WrongTokenSidIsRejected()
    {
        var result = ServicePipeServerIdentityPolicy.Evaluate(
            CreateValidEvidence() with { TokenUserSid = "S-1-5-21-123" },
            ExpectedServicePath);

        Assert.IsFalse(result.Verified);
        Assert.AreEqual(
            "ipc.server-identity.token-sid-mismatch",
            result.ReasonCode);
    }

    [TestMethod]
    public void WrongServerSessionIsRejected()
    {
        var result = ServicePipeServerIdentityPolicy.Evaluate(
            CreateValidEvidence() with { PipeServerSessionId = 7 },
            ExpectedServicePath);

        Assert.IsFalse(result.Verified);
        Assert.AreEqual(
            "ipc.server-identity.pipe-session-mismatch",
            result.ReasonCode);
    }

    [TestMethod]
    public void WrongProcessPathIsRejected()
    {
        var result = ServicePipeServerIdentityPolicy.Evaluate(
            CreateValidEvidence() with
            {
                ProcessExecutablePath = Path.Combine(
                    Path.GetDirectoryName(ExpectedServicePath)!,
                    "Impostor.Service.exe"),
            },
            ExpectedServicePath);

        Assert.IsFalse(result.Verified);
        Assert.AreEqual(
            "ipc.server-identity.process-path-mismatch",
            result.ReasonCode);
    }

    [TestMethod]
    public void ReparseLikeCanonicalTargetIsRejected()
    {
        var otherPath = Path.Combine(
            Path.GetDirectoryName(ExpectedServicePath)!,
            "redirected",
            "DuskFlowFence.Service.exe");
        var result = ServicePipeServerIdentityPolicy.Evaluate(
            CreateValidEvidence() with
            {
                InstalledCanonicalExecutablePath = otherPath,
                ProcessCanonicalExecutablePath = otherPath,
            },
            ExpectedServicePath);

        Assert.IsFalse(result.Verified);
        Assert.AreEqual(
            "ipc.server-identity.canonical-path-mismatch",
            result.ReasonCode);
    }

    [TestMethod]
    public async Task VerifierUsesInjectedPlatformEvidenceWithoutStartingService()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Windows named-pipe verification is Windows-only.");
        }

        var pipeName = $"DuskFlowFence.IdentityTest.{Guid.NewGuid():N}";
        await using var server = new NamedPipeServerStream(
            pipeName,
            PipeDirection.InOut,
            1,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous);
        await using var client = new NamedPipeClientStream(
            ".",
            pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous);
        var wait = server.WaitForConnectionAsync();
        await client.ConnectAsync(5_000);
        await wait;
        var source = new FixedEvidenceSource(CreateValidEvidence());
        var verifier = new WindowsServicePipeServerIdentityVerifier(
            ExpectedServicePath,
            IpcProtocol.ServiceName,
            source);

        var result = await verifier.VerifyAsync(client);

        Assert.IsTrue(result.Verified);
        Assert.AreEqual(1, source.CaptureCount);
        Assert.AreEqual(IpcProtocol.ServiceName, source.ServiceName);
        Assert.AreEqual(ExpectedServicePath, source.ExpectedExecutablePath);
    }

    private static WindowsServicePipeServerIdentityEvidence CreateValidEvidence()
    {
        const int processId = 4242;
        var hash = new string('A', 64);
        return new WindowsServicePipeServerIdentityEvidence
        {
            PipeServerProcessId = processId,
            ServiceProcessId = processId,
            ServiceIsRunning = true,
            ServiceIsOwnProcess = true,
            PipeServerSessionId = 0,
            ProcessSessionId = 0,
            TokenIdentityState = WindowsProcessTokenIdentityState.Verified,
            TokenUserSid = "S-1-5-18",
            TokenSessionId = 0,
            ServiceAccountName = "LocalSystem",
            ServiceConfiguredExecutablePath = ExpectedServicePath,
            ProcessExecutablePath = ExpectedServicePath,
            InstalledCanonicalExecutablePath = ExpectedServicePath,
            ProcessCanonicalExecutablePath = ExpectedServicePath,
            InstalledExecutableSha256 = hash,
            ProcessExecutableSha256 = hash,
        };
    }

    private sealed class FixedEvidenceSource(
        WindowsServicePipeServerIdentityEvidence evidence) :
        IWindowsServicePipeServerIdentityEvidenceSource
    {
        public int CaptureCount { get; private set; }

        public string? ServiceName { get; private set; }

        public string? ExpectedExecutablePath { get; private set; }

        public ValueTask<WindowsServicePipeServerIdentityEvidence> CaptureAsync(
            NamedPipeClientStream pipe,
            string serviceName,
            string expectedServiceExecutablePath,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Assert.IsTrue(pipe.IsConnected);
            CaptureCount++;
            ServiceName = serviceName;
            ExpectedExecutablePath = expectedServiceExecutablePath;
            return ValueTask.FromResult(evidence);
        }
    }
}
