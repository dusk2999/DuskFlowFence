using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;
using DuskFlowFence.CoreShim;
using DuskFlowFence.V2rayN.Abstractions.Supervision;
using DuskFlowFence.V2rayN.V7.Supervision;

namespace DuskFlowFence.Tests.Integration.CoreShim;

[TestClass]
public sealed class CoreShimSupervisionTests
{
    [TestMethod]
    public async Task DeniedApprovalNeverStartsAnyCoreProcess()
    {
        using var files = await ShimFiles.CreateAsync(wait: false, runExitCode: 0).ConfigureAwait(false);
        var host = new CountingProcessHost();
        var runner = new CoreShimRunner(
            new DelegateApprovalClient(static (request, _) =>
                Task.FromResult(CoreLaunchApproval.Denied(request, "guard_not_armed"))),
            host,
            files.IdentitySource);

        var exception = await Assert.ThrowsAsync<CoreSupervisionException>(() => runner.RunAsync(
            files.Session,
            files.Command,
            CancellationToken.None)).ConfigureAwait(false);

        Assert.AreEqual("guard_not_armed", exception.ErrorCode);
        Assert.AreEqual(0, host.StartCount);
        Assert.IsFalse(File.Exists(files.LogPath));
    }

    [TestMethod]
    public async Task ApprovedHashTamperingFailsBeforeCoreCheck()
    {
        using var files = await ShimFiles.CreateAsync(wait: false, runExitCode: 0).ConfigureAwait(false);
        var host = new CountingProcessHost();
        var actualHash = await CoreFileHash.Sha256Async(files.ActualCorePath).ConfigureAwait(false);
        var runner = new CoreShimRunner(
            new DelegateApprovalClient((request, _) => Task.FromResult(new CoreLaunchApproval(
                CoreSupervisionProtocol.Version,
                Approved: true,
                ErrorCode: null,
                request.RequestNonce,
                new string('C', 64),
                request.Generation,
                request.V2rayNVersion,
                request.CoreKind,
                files.ActualCorePath,
                actualHash,
                files.PatchedConfigPath,
                new string('0', 64),
                DateTimeOffset.UtcNow + TimeSpan.FromSeconds(20)))),
            host,
            files.IdentitySource);

        var exception = await Assert.ThrowsAsync<CoreSupervisionException>(() => runner.RunAsync(
            files.Session,
            files.Command,
            CancellationToken.None)).ConfigureAwait(false);

        Assert.AreEqual("approved_file_hash_mismatch", exception.ErrorCode);
        Assert.AreEqual(0, host.StartCount);
    }

    [TestMethod]
    public async Task FakeLocalCoreMustPassCheckBeforeRunAndExitCodeIsForwarded()
    {
        using var files = await ShimFiles.CreateAsync(wait: false, runExitCode: 17).ConfigureAwait(false);
        var runner = new CoreShimRunner(
            files.CreateApprovalClient(),
            new SupervisedCoreProcessHost(Stream.Null, Stream.Null),
            files.IdentitySource);

        var exitCode = await runner.RunAsync(files.Session, files.Command, CancellationToken.None).ConfigureAwait(false);

        Assert.AreEqual(17, exitCode);
        var entries = await ReadLogAsync(files.LogPath).ConfigureAwait(false);
        Assert.HasCount(2, entries);
        Assert.AreEqual("check", entries[0].Phase);
        Assert.AreEqual("run", entries[1].Phase);
        CollectionAssert.Contains(entries[0].Arguments, "-test");
        CollectionAssert.DoesNotContain(entries[1].Arguments, "-test");
        Assert.AreEqual(files.PatchedConfigPath, entries[1].Arguments[2]);
    }

    [TestMethod]
    public async Task FailedBuiltInCheckNeverRunsFakeCore()
    {
        using var files = await ShimFiles.CreateAsync(wait: false, runExitCode: 0, valid: false).ConfigureAwait(false);
        var runner = new CoreShimRunner(
            files.CreateApprovalClient(),
            new SupervisedCoreProcessHost(Stream.Null, Stream.Null),
            files.IdentitySource);

        var exception = await Assert.ThrowsAsync<CoreSupervisionException>(() => runner.RunAsync(
            files.Session,
            files.Command,
            CancellationToken.None)).ConfigureAwait(false);

        Assert.AreEqual("core_config_check_failed", exception.ErrorCode);
        var entries = await ReadLogAsync(files.LogPath).ConfigureAwait(false);
        Assert.HasCount(1, entries);
        Assert.AreEqual("check", entries[0].Phase);
    }

    [TestMethod]
    public async Task CancelingWrapperTerminatesWaitingChildInKillOnCloseJob()
    {
        using var files = await ShimFiles.CreateAsync(wait: true, runExitCode: 0).ConfigureAwait(false);
        var runner = new CoreShimRunner(
            files.CreateApprovalClient(),
            new SupervisedCoreProcessHost(Stream.Null, Stream.Null),
            files.IdentitySource);
        using var cancellation = new CancellationTokenSource();

        var runTask = runner.RunAsync(files.Session, files.Command, cancellation.Token);
        await WaitUntilAsync(() => File.Exists(files.PidPath), TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        var childProcessId = int.Parse(
            await File.ReadAllTextAsync(files.PidPath).ConfigureAwait(false),
            System.Globalization.CultureInfo.InvariantCulture);
        cancellation.Cancel();

        await Assert.ThrowsAsync<OperationCanceledException>(() => runTask).ConfigureAwait(false);
        await WaitUntilAsync(() => !IsProcessRunning(childProcessId), TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        Assert.IsFalse(IsProcessRunning(childProcessId));
    }

    [TestMethod]
    public async Task LosingAuthenticatedServiceLifetimeTerminatesWaitingChildFailClosed()
    {
        using var files = await ShimFiles.CreateAsync(wait: true, runExitCode: 0).ConfigureAwait(false);
        using var serviceDisconnected = new CancellationTokenSource();
        var runner = new CoreShimRunner(
            files.CreateApprovalClient(serviceDisconnected.Token),
            new SupervisedCoreProcessHost(Stream.Null, Stream.Null),
            files.IdentitySource);

        var runTask = runner.RunAsync(files.Session, files.Command, CancellationToken.None);
        await WaitUntilAsync(() => File.Exists(files.PidPath), TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        var childProcessId = int.Parse(
            await File.ReadAllTextAsync(files.PidPath).ConfigureAwait(false),
            System.Globalization.CultureInfo.InvariantCulture);

        serviceDisconnected.Cancel();

        var exception = await Assert.ThrowsAsync<CoreSupervisionException>(() => runTask).ConfigureAwait(false);
        Assert.AreEqual("service_liveness_lost", exception.ErrorCode);
        await WaitUntilAsync(() => !IsProcessRunning(childProcessId), TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        Assert.IsFalse(IsProcessRunning(childProcessId));
    }

    [TestMethod]
    public async Task AclPipeAuthenticatesProcessAndReturnsOneTimeApproval()
    {
        using var files = await ShimFiles.CreateAsync(wait: false, runExitCode: 0).ConfigureAwait(false);
        var sid = WindowsIdentity.GetCurrent(TokenAccessLevels.Query).User
            ?? throw new AssertFailedException("Current Windows SID is unavailable.");
        var expectedShimPath = Environment.ProcessPath
            ?? throw new AssertFailedException("Current process path is unavailable.");
        var session = CoreShimSessionSettings.CreateFresh(91, SupervisedCoreKind.Xray);
        var sourceHash = await CoreFileHash.Sha256Async(files.SourceConfigPath).ConfigureAwait(false);
        var actualHash = await CoreFileHash.Sha256Async(files.ActualCorePath).ConfigureAwait(false);
        var patchedHash = await CoreFileHash.Sha256Async(files.PatchedConfigPath).ConfigureAwait(false);
        var request = new CoreLaunchRequest(
            CoreSupervisionProtocol.Version,
            Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)),
            session.Generation,
            session.V2rayNVersion,
            session.CoreKind,
            files.SourceConfigPath,
            sourceHash,
            new CoreProcessIdentity(Environment.ProcessId, 0, expectedShimPath, sid.Value),
            DateTimeOffset.UtcNow);
        var server = new CoreApprovalPipeServer(
            new CoreApprovalServerSession(
                session,
                expectedShimPath,
                sid,
                TimeSpan.FromSeconds(10),
                TimeSpan.FromSeconds(10)),
            new DelegateCoreLaunchApprovalProvider((approvedRequest, _) => ValueTask.FromResult(
                new CoreLaunchApproval(
                    CoreSupervisionProtocol.Version,
                    Approved: true,
                    ErrorCode: null,
                    approvedRequest.RequestNonce,
                    ApprovalNonce: null,
                    approvedRequest.Generation,
                    approvedRequest.V2rayNVersion,
                    approvedRequest.CoreKind,
                    files.ActualCorePath,
                    actualHash,
                    files.PatchedConfigPath,
                    patchedHash,
                    DateTimeOffset.UtcNow))),
            static _ => new TestLifetimeBinding());

        var serverTask = server.ApproveOnceAsync(CancellationToken.None);
        await using var lease = await new CoreApprovalPipeClient(TimeSpan.FromSeconds(10)).RequestApprovalAsync(
            request,
            session,
            CancellationToken.None).ConfigureAwait(false);
        var response = lease.Approval;
        Assert.IsFalse(
            serverTask.IsCompleted,
            "The approval server must stay connected as the Service lifetime tether.");
        await lease.DisposeAsync().ConfigureAwait(false);
        var served = await serverTask.ConfigureAwait(false);

        Assert.IsTrue(response.Approved, response.ErrorCode);
        Assert.AreEqual(served, response);
        Assert.IsTrue(CoreFileHash.IsSha256(response.ApprovalNonce));
        var secondUse = await Assert.ThrowsAsync<CoreSupervisionException>(
            () => server.ApproveOnceAsync(CancellationToken.None)).ConfigureAwait(false);
        Assert.AreEqual("approval_already_consumed", secondUse.ErrorCode);
    }

    [TestMethod]
    public async Task ServiceLifetimeJobTerminatesAuthenticatedProcessWhenHandleCloses()
    {
        using var files = await ShimFiles.CreateAsync(wait: true, runExitCode: 0).ConfigureAwait(false);
        var startInfo = new ProcessStartInfo
        {
            FileName = files.ActualCorePath,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        startInfo.ArgumentList.Add("run");
        startInfo.ArgumentList.Add("-c");
        startInfo.ArgumentList.Add(files.PatchedConfigPath);
        using var process = Process.Start(startInfo)
            ?? throw new AssertFailedException("The lifetime-job test process did not start.");
        await WaitUntilAsync(() => File.Exists(files.PidPath), TimeSpan.FromSeconds(10)).ConfigureAwait(false);

        var lifetime = WindowsServiceLifetimeJob.CreateAndAssign(process.Id);
        lifetime.Dispose();

        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        Assert.IsTrue(process.HasExited);
    }

    [TestMethod]
    public async Task ApprovalServerRefusesANamePreoccupiedByAnotherPipeServer()
    {
        using var session = CoreShimSessionSettings.CreateFresh(92, SupervisedCoreKind.Xray);
        using var preoccupied = new NamedPipeServerStream(
            session.PipeName,
            PipeDirection.InOut,
            maxNumberOfServerInstances: 1,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous);
        var sid = WindowsIdentity.GetCurrent(TokenAccessLevels.Query).User
            ?? throw new AssertFailedException("Current Windows SID is unavailable.");
        var server = new CoreApprovalPipeServer(
            new CoreApprovalServerSession(
                session,
                Environment.ProcessPath!,
                sid,
                TimeSpan.FromSeconds(1),
                TimeSpan.FromSeconds(1)),
            new DelegateCoreLaunchApprovalProvider(static (request, _) =>
                ValueTask.FromResult(CoreLaunchApproval.Denied(request, "unused"))),
            static _ => new TestLifetimeBinding());

        _ = await Assert.ThrowsAsync<IOException>(
            () => server.ApproveOnceAsync(CancellationToken.None)).ConfigureAwait(false);
    }

    private static async Task<IReadOnlyList<FakeCoreLogEntry>> ReadLogAsync(string path)
    {
        var lines = await File.ReadAllLinesAsync(path).ConfigureAwait(false);
        return lines.Select(static line => JsonSerializer.Deserialize<FakeCoreLogEntry>(line)!).ToArray();
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline)
            {
                Assert.Fail("The expected process state was not reached before the timeout.");
            }

            await Task.Delay(25).ConfigureAwait(false);
        }
    }

    private static bool IsProcessRunning(int processId)
    {
        try
        {
            using var process = Process.GetProcessById(processId);
            return !process.HasExited;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private sealed class DelegateApprovalClient(
        Func<CoreLaunchRequest, CancellationToken, Task<CoreLaunchApproval>> callback)
        : ICoreLaunchApprovalClient
    {
        private readonly CancellationToken _serviceDisconnected;

        public DelegateApprovalClient(
            Func<CoreLaunchRequest, CancellationToken, Task<CoreLaunchApproval>> callback,
            CancellationToken serviceDisconnected)
            : this(callback)
        {
            _serviceDisconnected = serviceDisconnected;
        }

        public async Task<ICoreLaunchApprovalLease> RequestApprovalAsync(
            CoreLaunchRequest request,
            CoreShimSessionSettings session,
            CancellationToken cancellationToken)
        {
            var approval = await callback(request, cancellationToken).ConfigureAwait(false);
            return new TestApprovalLease(approval, _serviceDisconnected);
        }
    }

    private sealed class TestApprovalLease(
        CoreLaunchApproval approval,
        CancellationToken serviceDisconnected) : ICoreLaunchApprovalLease
    {
        public CoreLaunchApproval Approval { get; } = approval;

        public CancellationToken ServiceDisconnected { get; } = serviceDisconnected;

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class TestLifetimeBinding : IServiceLifetimeBinding
    {
        public void Dispose()
        {
        }

        public Task WaitForRootExitAsync(CancellationToken cancellationToken)
        {
            return Task.CompletedTask;
        }
    }

    private sealed class CountingProcessHost : ISupervisedCoreProcessHost
    {
        public int StartCount { get; private set; }

        public Task<int> RunAsync(
            string executablePath,
            IReadOnlyList<string> arguments,
            CancellationToken cancellationToken)
        {
            StartCount++;
            return Task.FromResult(0);
        }
    }

    private sealed class FixedIdentitySource(CoreProcessIdentity identity) : ICoreProcessIdentitySource
    {
        public CoreProcessIdentity Capture() => identity;
    }

    private sealed class ShimFiles : IDisposable
    {
        private ShimFiles(
            string directory,
            string sourceConfigPath,
            string patchedConfigPath,
            string logPath,
            string pidPath,
            string actualCorePath,
            CoreShimSessionSettings session,
            V2rayN7234CoreCommand command,
            ICoreProcessIdentitySource identitySource)
        {
            Directory = directory;
            SourceConfigPath = sourceConfigPath;
            PatchedConfigPath = patchedConfigPath;
            LogPath = logPath;
            PidPath = pidPath;
            ActualCorePath = actualCorePath;
            Session = session;
            Command = command;
            IdentitySource = identitySource;
        }

        public string Directory { get; }

        public string SourceConfigPath { get; }

        public string PatchedConfigPath { get; }

        public string LogPath { get; }

        public string PidPath { get; }

        public string ActualCorePath { get; }

        public CoreShimSessionSettings Session { get; }

        public V2rayN7234CoreCommand Command { get; }

        public ICoreProcessIdentitySource IdentitySource { get; }

        public static async Task<ShimFiles> CreateAsync(bool wait, int runExitCode, bool valid = true)
        {
            var directory = Path.Combine(Path.GetTempPath(), "DuskFlowFence-CoreShimTests", Guid.NewGuid().ToString("N"));
            System.IO.Directory.CreateDirectory(directory);
            var source = Path.Combine(directory, "source.json");
            var patched = Path.Combine(directory, "patched.json");
            var log = Path.Combine(directory, "fake-core.log");
            var pid = Path.Combine(directory, "fake-core.pid");
            await File.WriteAllTextAsync(source, "{}").ConfigureAwait(false);
            await File.WriteAllTextAsync(
                patched,
                JsonSerializer.Serialize(new FakeCoreConfiguration(valid, log, pid, wait, runExitCode))).ConfigureAwait(false);
            var actualCore = Path.ChangeExtension(typeof(DuskFlowFence.FakeCore.AssemblyMarker).Assembly.Location, ".exe");
            var session = CoreShimSessionSettings.CreateFresh(25, SupervisedCoreKind.Xray);
            var command = V2rayN7234CoreCommand.Parse(
                SupervisedCoreKind.Xray,
                ["run", "-c", source],
                directory);
            var identity = new FixedIdentitySource(new CoreProcessIdentity(
                Environment.ProcessId,
                0,
                Path.Combine(directory, "xray.exe"),
                "S-1-5-21-test"));
            return new ShimFiles(directory, source, patched, log, pid, actualCore, session, command, identity);
        }

        public DelegateApprovalClient CreateApprovalClient(
            CancellationToken serviceDisconnected = default)
        {
            return new DelegateApprovalClient(
                async (request, _) => await CreateApprovalAsync(request).ConfigureAwait(false),
                serviceDisconnected);
        }

        public async Task<CoreLaunchApproval> CreateApprovalAsync(CoreLaunchRequest request)
        {
            return new CoreLaunchApproval(
                CoreSupervisionProtocol.Version,
                Approved: true,
                ErrorCode: null,
                request.RequestNonce,
                new string('C', 64),
                request.Generation,
                request.V2rayNVersion,
                request.CoreKind,
                ActualCorePath,
                await CoreFileHash.Sha256Async(ActualCorePath).ConfigureAwait(false),
                PatchedConfigPath,
                await CoreFileHash.Sha256Async(PatchedConfigPath).ConfigureAwait(false),
                DateTimeOffset.UtcNow + TimeSpan.FromSeconds(20));
        }

        public void Dispose()
        {
            try
            {
                System.IO.Directory.Delete(Directory, recursive: true);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }

    private sealed record FakeCoreConfiguration(
        bool Valid,
        string LogPath,
        string? PidPath,
        bool Wait,
        int RunExitCode);

    private sealed record FakeCoreLogEntry(string Phase, int ProcessId, string[] Arguments);
}
