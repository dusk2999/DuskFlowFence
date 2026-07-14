using DuskFlowFence.App.Core;
using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;
using DuskFlowFence.Update;

namespace DuskFlowFence.Tests.Unit.App;

[TestClass]
public sealed class ExitCoordinatorTests
{
    [TestMethod]
    public async Task ExitCompletesOnlyAfterAcceptedCommandAndRestoredSignedState()
    {
        var client = new FakeProtectionServiceClient
        {
            ConnectionState = ServiceConnectionState.Connected,
            LastVerifiedStatus = AppTestData.ReadyStatus(),
            CommandResult = new CommandResult(
                Guid.NewGuid(),
                CommandResultCode.Accepted,
                "recovery.started",
                1),
            WaitResult = AppTestData.ReadyStatus(
                sequence: 2,
                state: ProtectionState.Idle),
        };
        var coordinator = new ExitCoordinator(client);

        var result = await coordinator.ExitAndRestoreAsync(userConfirmed: true);

        Assert.IsTrue(result.IsCompleted);
        Assert.AreEqual(ClientCommandKind.ExitAndRestore, client.LastCommand);
        Assert.IsTrue(client.WaitWasRequested);
    }

    [TestMethod]
    public async Task DisconnectedOrRejectedServiceNeverLooksLikeSuccessfulRestore()
    {
        var disconnected = new FakeProtectionServiceClient
        {
            ConnectionState = ServiceConnectionState.Disconnected,
        };
        var disconnectedResult = await new ExitCoordinator(disconnected)
            .ExitAndRestoreAsync(userConfirmed: true);

        var rejected = new FakeProtectionServiceClient
        {
            ConnectionState = ServiceConnectionState.Connected,
            LastVerifiedStatus = AppTestData.ReadyStatus(),
            CommandResult = new CommandResult(
                Guid.NewGuid(),
                CommandResultCode.Conflict,
                "recovery.conflict",
                1),
        };
        var rejectedResult = await new ExitCoordinator(rejected)
            .ExitAndRestoreAsync(userConfirmed: true);

        Assert.AreEqual(
            ExitRestoreOutcomeKind.ServiceUnavailable,
            disconnectedResult.Kind);
        Assert.AreEqual(ExitRestoreOutcomeKind.Rejected, rejectedResult.Kind);
        Assert.IsFalse(disconnectedResult.IsCompleted);
        Assert.IsFalse(rejectedResult.IsCompleted);
    }

    [TestMethod]
    public async Task UpdateRequiresExplicitConsentAndRestoresProtectionBeforeDownload()
    {
        var client = new FakeProtectionServiceClient
        {
            ConnectionState = ServiceConnectionState.Connected,
            LastVerifiedStatus = AppTestData.ReadyStatus(),
            CommandResult = new CommandResult(
                Guid.NewGuid(),
                CommandResultCode.Accepted,
                "recovery.started",
                1),
            WaitResult = AppTestData.ReadyStatus(
                sequence: 2,
                state: ProtectionState.Idle),
        };
        var downloader = new RecordingUpdateDownloader();
        var workflow = new UpdateWorkflow(
            client,
            new ExitCoordinator(client),
            downloader);
        var release = CreateRelease();

        var cancelled = await workflow.PrepareAsync(release, userConfirmed: false);
        var prepared = await workflow.PrepareAsync(release, userConfirmed: true);

        Assert.IsFalse(cancelled.ReadyToInstall);
        Assert.IsTrue(prepared.ReadyToInstall);
        Assert.AreEqual(ClientCommandKind.ExitAndRestore, client.LastCommand);
        Assert.IsTrue(client.WaitWasRequested);
        Assert.AreEqual(1, downloader.DownloadCount);
    }

    private static UpdateRelease CreateRelease() => new(
        new Version(1, 2, 3),
        "v1.2.3",
        "DuskFlowFence 1.2.3",
        "stable",
        new Uri("https://github.com/example/duskflowfence/releases/tag/v1.2.3"),
        new Uri("https://github.com/example/duskflowfence/releases/download/v1.2.3/DuskFlowFence-Setup-x64.exe"),
        "DuskFlowFence-Setup-x64.exe",
        10,
        new string('A', 64),
        DateTimeOffset.UtcNow);

    private sealed class RecordingUpdateDownloader : IUpdatePackageDownloader
    {
        public int DownloadCount { get; private set; }

        public ValueTask<string> DownloadAsync(
            UpdateRelease release,
            CancellationToken cancellationToken = default)
        {
            DownloadCount++;
            return ValueTask.FromResult(Path.GetFullPath(release.AssetName));
        }
    }

    private sealed class FakeProtectionServiceClient : IProtectionServiceClient
    {
        public event EventHandler<ServiceConnectionChanged>? ConnectionChanged
        {
            add { }
            remove { }
        }

        public event EventHandler<VerifiedStatusReceived>? StatusReceived
        {
            add { }
            remove { }
        }

        public event EventHandler<VerifiedStatusReceived>? PromptRequested
        {
            add { }
            remove { }
        }

        public ServiceConnectionState ConnectionState { get; init; }

        public StatusSnapshot? LastVerifiedStatus { get; init; }

        public CommandResult CommandResult { get; init; } = new(
            Guid.NewGuid(),
            CommandResultCode.Rejected,
            "not-configured",
            0);

        public StatusSnapshot? WaitResult { get; init; }

        public ClientCommandKind? LastCommand { get; private set; }

        public bool WaitWasRequested { get; private set; }

        public ValueTask ConnectAsync(CancellationToken cancellationToken = default) =>
            ValueTask.CompletedTask;

        public ValueTask<CommandResult> SendCommandAsync(
            ClientCommandKind kind,
            OutageId? outageId = null,
            bool riskConfirmed = false,
            Guid? riskChallengeId = null,
            DuskFlowFenceSettings? settings = null,
            long? expectedSettingsRevision = null,
            CancellationToken cancellationToken = default)
        {
            LastCommand = kind;
            return ValueTask.FromResult(CommandResult);
        }

        public ValueTask<StatusSnapshot> WaitForStatusAsync(
            Func<StatusSnapshot, bool> predicate,
            TimeSpan timeout,
            CancellationToken cancellationToken = default)
        {
            WaitWasRequested = true;
            if (WaitResult is not null && predicate(WaitResult))
            {
                return ValueTask.FromResult(WaitResult);
            }

            throw new TimeoutException("No matching status.");
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
