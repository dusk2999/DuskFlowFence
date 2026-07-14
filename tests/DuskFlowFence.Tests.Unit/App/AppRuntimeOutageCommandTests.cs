using System.Windows.Threading;
using DuskFlowFence.App;
using DuskFlowFence.App.Core;
using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;

namespace DuskFlowFence.Tests.Unit.App;

[TestClass]
public sealed class AppRuntimeOutageCommandTests
{
    [TestMethod]
    public async Task RevokeOverrideSendsCurrentVerifiedOutageId()
    {
        var outageId = new OutageId(41);
        var client = new RecordingProtectionServiceClient
        {
            LastVerifiedStatus = AppTestData.ReadyStatus(
                state: ProtectionState.CampusOverride,
                outageId: outageId),
        };
        await using var runtime = CreateRuntime(client);

        var result = await runtime.RevokeOverrideAsync();

        Assert.IsTrue(result.Succeeded);
        Assert.AreEqual(ClientCommandKind.RevokeCampusOverride, client.LastCommand);
        Assert.AreEqual(outageId, client.LastOutageId);
    }

    [TestMethod]
    public async Task ManualBlockedStateCommandSendsCurrentVerifiedOutageId()
    {
        var outageId = new OutageId(42);
        var client = new RecordingProtectionServiceClient
        {
            LastVerifiedStatus = AppTestData.ReadyStatus(
                state: ProtectionState.MobileLostBlocked,
                outageId: outageId),
        };
        await using var runtime = CreateRuntime(client);

        var result = await runtime.ReopenBlockedStateAsync();

        Assert.IsTrue(result.Succeeded);
        Assert.AreEqual(ClientCommandKind.ReopenBlockedStatePrompt, client.LastCommand);
        Assert.AreEqual(outageId, client.LastOutageId);
    }

    [TestMethod]
    public async Task OutageScopedCommandsFailLocallyWithoutVerifiedOutage()
    {
        var client = new RecordingProtectionServiceClient
        {
            LastVerifiedStatus = AppTestData.ReadyStatus(),
        };
        await using var runtime = CreateRuntime(client);

        var revoke = await runtime.RevokeOverrideAsync();
        var reopen = await runtime.ReopenBlockedStateAsync();

        Assert.IsFalse(revoke.Succeeded);
        Assert.IsFalse(reopen.Succeeded);
        Assert.AreEqual("outage.none", revoke.ReasonCode);
        Assert.AreEqual("outage.none", reopen.ReasonCode);
        Assert.IsNull(client.LastCommand);
    }

    private static AppRuntime CreateRuntime(IProtectionServiceClient client)
    {
        var settingsPath = Path.Combine(
            Path.GetTempPath(),
            "DuskFlowFence.Tests",
            Guid.NewGuid().ToString("N"),
            "settings.json");
        return new AppRuntime(Dispatcher.CurrentDispatcher, settingsPath, client);
    }

    private sealed class RecordingProtectionServiceClient : IProtectionServiceClient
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

        public ServiceConnectionState ConnectionState => ServiceConnectionState.Connected;

        public StatusSnapshot? LastVerifiedStatus { get; init; }

        public ClientCommandKind? LastCommand { get; private set; }

        public OutageId? LastOutageId { get; private set; }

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
            LastOutageId = outageId;
            return ValueTask.FromResult(new CommandResult(
                Guid.NewGuid(),
                CommandResultCode.Accepted,
                "ipc.accepted",
                LastVerifiedStatus?.Sequence ?? 0));
        }

        public ValueTask<StatusSnapshot> WaitForStatusAsync(
            Func<StatusSnapshot, bool> predicate,
            TimeSpan timeout,
            CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
