using System.Collections.Immutable;
using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;
using DuskFlowFence.Network.Abstractions.Wfp;
using DuskFlowFence.Service.Coordination;
using DuskFlowFence.Service.Runtime;

namespace DuskFlowFence.Tests.Integration.ServiceCoordination;

[TestClass]
public sealed class ServiceIpcDispatcherTests
{
    [TestMethod]
    public async Task LeakSelfTestUsesAlreadyPersistedSettingsWithoutSecondSave()
    {
        var harness = CreateHarness();
        var command = Command(
            ClientCommandKind.RunLeakSelfTest,
            expectedStatusSequence: harness.Status.CurrentSequence);

        var result = await harness.Dispatcher.DispatchAsync(command, CancellationToken.None);

        Assert.AreEqual(CommandResultCode.Accepted, result.Code);
        Assert.AreEqual("ipc.leak-test-passed", result.ReasonCode);
        Assert.AreEqual(1, harness.LeakRunner.RunCount);
        Assert.AreEqual(0, harness.Settings.SaveCount);
        Assert.AreEqual(LeakSelfTestState.Passed, result.Status.LeakSelfTest.State);
    }

    [TestMethod]
    public async Task LeakSelfTestRejectsStaleStatusBeforeRunningProbe()
    {
        var harness = CreateHarness();
        var command = Command(
            ClientCommandKind.RunLeakSelfTest,
            expectedStatusSequence: harness.Status.CurrentSequence + 1);

        var result = await harness.Dispatcher.DispatchAsync(command, CancellationToken.None);

        Assert.AreEqual(CommandResultCode.Conflict, result.Code);
        Assert.AreEqual("ipc.status-sequence-stale", result.ReasonCode);
        Assert.AreEqual(0, harness.LeakRunner.RunCount);
    }

    [TestMethod]
    public async Task SaveSettingsReportsRevisionConflictFromCasStore()
    {
        var harness = CreateHarness();
        var command = Command(
            ClientCommandKind.SaveSettings,
            expectedStatusSequence: harness.Status.CurrentSequence) with
        {
            ExpectedSettingsRevision = harness.Settings.Current.Revision + 1,
            Settings = harness.Settings.Current.Settings,
        };

        var result = await harness.Dispatcher.DispatchAsync(command, CancellationToken.None);

        Assert.AreEqual(CommandResultCode.Conflict, result.Code);
        Assert.AreEqual("ipc.settings-revision-stale", result.ReasonCode);
        Assert.AreEqual(1, harness.Settings.SaveCount);
    }

    [TestMethod]
    public async Task OutageCommandWithoutOutageIdentityIsRejectedAsStale()
    {
        var harness = CreateHarness();
        var command = Command(
            ClientCommandKind.ContinueBlocking,
            expectedStatusSequence: harness.Status.CurrentSequence);

        var result = await harness.Dispatcher.DispatchAsync(command, CancellationToken.None);

        Assert.AreEqual(CommandResultCode.StaleOutage, result.Code);
        Assert.AreEqual("ipc.outage-id-required", result.ReasonCode);
    }

    private static Harness CreateHarness()
    {
        var settings = new FakeServiceSettings(CreateValidSettings());
        var runtime = new RuntimeStateStore();
        var status = new ServiceStatusStore(runtime, settings);
        var coordinator = new ProtectionCoordinator(
            new UnusedFactsSource(),
            new UnusedExecutor(),
            status,
            PolicySettings.Default);
        var leak = new PassedLeakSelfTestRunner();
        return new Harness(
            new ServiceIpcDispatcher(coordinator, settings, status, leak),
            status,
            settings,
            leak);
    }

    private static ClientCommand Command(
        ClientCommandKind kind,
        long expectedStatusSequence) => new(
        Guid.NewGuid(),
        Guid.NewGuid(),
        CommandSequence: 1,
        expectedStatusSequence,
        SessionNonce: "test-session-nonce",
        kind,
        OutageId: null,
        RiskConfirmed: false,
        DateTimeOffset.UtcNow);

    private static DuskFlowFenceSettings CreateValidSettings() => new()
    {
        ExternalDoh = new DohProfile
        {
            DisplayName = "Test DoH",
            Endpoint = "https://cloudflare-dns.com/dns-query",
            TlsHostName = "cloudflare-dns.com",
            BootstrapAddresses = ["1.1.1.1"],
        },
    };

    private sealed record Harness(
        ServiceIpcDispatcher Dispatcher,
        ServiceStatusStore Status,
        FakeServiceSettings Settings,
        PassedLeakSelfTestRunner LeakRunner);

    private sealed class FakeServiceSettings : IServiceSettings
    {
        public FakeServiceSettings(DuskFlowFenceSettings settings)
        {
            Current = new SettingsSnapshot(
                5,
                settings,
                SettingsValidator.Validate(settings, requireProtectionReady: false));
        }

        public SettingsSnapshot Current { get; private set; }

        public int SaveCount { get; private set; }

        public ValueTask InitializeAsync(CancellationToken cancellationToken = default) =>
            ValueTask.CompletedTask;

        public SettingsValidationResult Validate(
            DuskFlowFenceSettings settings,
            bool requireProtectionReady) => SettingsValidator.Validate(
            settings,
            requireProtectionReady);

        public ValueTask<SettingsSaveResult> SaveAsync(
            long expectedRevision,
            DuskFlowFenceSettings settings,
            CancellationToken cancellationToken = default)
        {
            SaveCount++;
            if (expectedRevision != Current.Revision)
            {
                return ValueTask.FromResult(new SettingsSaveResult(
                    Saved: false,
                    RevisionConflict: true,
                    Current));
            }

            Current = new SettingsSnapshot(
                Current.Revision + 1,
                settings,
                Validate(settings, requireProtectionReady: false));
            return ValueTask.FromResult(new SettingsSaveResult(
                Saved: true,
                RevisionConflict: false,
                Current));
        }
    }

    private sealed class PassedLeakSelfTestRunner : ILeakSelfTestRunner
    {
        public int RunCount { get; private set; }

        public ValueTask<LeakSelfTestStatus> RunAsync(
            CancellationToken cancellationToken = default)
        {
            RunCount++;
            var now = DateTimeOffset.UtcNow;
            return ValueTask.FromResult(new LeakSelfTestStatus(
                Guid.NewGuid(),
                LeakSelfTestState.Passed,
                now,
                now,
                Enum.GetValues<LeakSelfTestCheckKind>()
                    .Select(static kind => new LeakSelfTestCheck(
                        kind,
                        LeakSelfTestState.Passed,
                        "test.passed"))
                    .ToImmutableArray()));
        }
    }

    private sealed class UnusedFactsSource : IProtectionFactsSource
    {
        public ValueTask<ProtectionFacts> CaptureAsync(
            long generation,
            bool protectionSessionRequested,
            CancellationToken cancellationToken) =>
            throw new AssertFailedException("Coordinator should not capture facts in this test.");
    }

    private sealed class UnusedExecutor : IProtectionActionExecutor
    {
        public ValueTask RecoverUnfinishedSessionAsync(CancellationToken cancellationToken) =>
            throw new AssertFailedException("Coordinator should not run in this test.");

        public ValueTask ExecuteAsync(
            PolicySnapshot snapshot,
            PolicyAction action,
            WfpTransactionCommitGuard commitGuard,
            CancellationToken cancellationToken) =>
            throw new AssertFailedException("Coordinator should not execute actions in this test.");

        public ValueTask EmergencyTightenAsync(
            long generation,
            string reasonCode,
            CancellationToken cancellationToken) =>
            throw new AssertFailedException("Coordinator should not tighten in this test.");

        public ValueTask EmergencyStopManagedTrafficAsync(
            string reasonCode,
            CancellationToken cancellationToken) =>
            throw new AssertFailedException("Coordinator should not stop traffic in this test.");
    }
}
