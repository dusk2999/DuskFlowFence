using System.Collections.Immutable;
using DuskFlowFence.Maintenance;

namespace DuskFlowFence.Tests.Integration.Maintenance;

[TestClass]
public sealed class MaintenanceCommandAndOrchestrationTests
{
    private static readonly string[] RestoreOrder =
    [
        "service.inspect",
        "service.stop",
        "state.inspect",
        "offline.restore",
        "state.inspect",
    ];

    [TestMethod]
    public async Task UnknownArgumentFailsStrictlyWithoutCheckingAdministrator()
    {
        var administrator = new FakeAdministrator(isAdministrator: true);
        var fixture = new OrchestratorFixture();
        var output = new StringWriter();
        var error = new StringWriter();

        var exitCode = await MaintenanceCommand.RunAsync(
            ["status", "--verbose"],
            administrator,
            fixture.Create(),
            output,
            error);

        Assert.AreEqual(MaintenanceExitCodes.UsageOrNotAdministrator, exitCode);
        Assert.AreEqual(0, administrator.ProbeCount);
        StringAssert.Contains(error.ToString(), "未知参数");
        Assert.IsEmpty(fixture.Events);
    }

    [TestMethod]
    public async Task ValidCommandRequiresAdministratorWithoutAutoElevation()
    {
        var administrator = new FakeAdministrator(isAdministrator: false);
        var fixture = new OrchestratorFixture();
        var error = new StringWriter();

        var exitCode = await MaintenanceCommand.RunAsync(
            ["restore"],
            administrator,
            fixture.Create(),
            new StringWriter(),
            error);

        Assert.AreEqual(MaintenanceExitCodes.UsageOrNotAdministrator, exitCode);
        Assert.AreEqual(1, administrator.ProbeCount);
        StringAssert.Contains(error.ToString(), "不会自动触发 UAC");
        Assert.IsEmpty(fixture.Events);
    }

    [TestMethod]
    public async Task RestoreStopsServiceBeforeInspectionAndOfflineRecovery()
    {
        var fixture = new OrchestratorFixture
        {
            InitialService = Service(MaintenanceServiceState.Running),
            StoppedService = Service(MaintenanceServiceState.Stopped),
        };
        fixture.Inspections.Enqueue(DirtyInspection(fixture.StoppedService));
        fixture.Inspections.Enqueue(CleanInspection(fixture.StoppedService));

        var (exitCode, report) = await fixture.Create().ExecuteAsync(
            MaintenanceCommandKind.Restore);

        Assert.AreEqual(MaintenanceExitCodes.Success, exitCode);
        Assert.IsTrue(report.IsClean);
        CollectionAssert.AreEqual(
            RestoreOrder,
            fixture.Events);
    }

    [TestMethod]
    public async Task VerifyCleanReturnsConflictAndJsonDoesNotClaimClean()
    {
        var fixture = new OrchestratorFixture
        {
            InitialService = Service(MaintenanceServiceState.Stopped),
        };
        fixture.Inspections.Enqueue(DirtyInspection(fixture.InitialService));
        var output = new StringWriter();

        var exitCode = await MaintenanceCommand.RunAsync(
            ["verify-clean", "--json"],
            new FakeAdministrator(isAdministrator: true),
            fixture.Create(),
            output,
            new StringWriter());

        Assert.AreEqual(MaintenanceExitCodes.Conflict, exitCode);
        StringAssert.Contains(output.ToString(), "\"isClean\": false");
        StringAssert.Contains(output.ToString(), "\"dnsCheckpointPresent\": true");
    }

    [TestMethod]
    public async Task VerifyIdleAcceptsRunningServiceOnlyWhenManagedSessionStateIsClean()
    {
        var running = Service(MaintenanceServiceState.Running);
        var fixture = new OrchestratorFixture { InitialService = running };
        fixture.Inspections.Enqueue(new MaintenanceInspection(
            running,
            DnsCheckpointPresent: false,
            RecoveryJournalPresent: false,
            [new MaintenanceFinding(
                "service.not-stopped",
                MaintenanceFindingSeverity.Residue,
                "service remains available")]));
        var output = new StringWriter();

        var exitCode = await MaintenanceCommand.RunAsync(
            ["verify-idle", "--json"],
            new FakeAdministrator(isAdministrator: true),
            fixture.Create(),
            output,
            new StringWriter());

        Assert.AreEqual(MaintenanceExitCodes.Success, exitCode);
        StringAssert.Contains(output.ToString(), "\"operation\": \"verify-idle\"");
        StringAssert.Contains(output.ToString(), "\"state\": \"running\"");
        StringAssert.Contains(output.ToString(), "\"isClean\": true");
        Assert.IsFalse(output.ToString().Contains(
            "service.not-stopped",
            StringComparison.Ordinal));
    }

    [TestMethod]
    public async Task VerifyIdleRejectsAnyResidueBeyondTheRunningService()
    {
        var running = Service(MaintenanceServiceState.Running);
        var fixture = new OrchestratorFixture { InitialService = running };
        fixture.Inspections.Enqueue(new MaintenanceInspection(
            running,
            DnsCheckpointPresent: false,
            RecoveryJournalPresent: false,
            [
                new MaintenanceFinding(
                    "service.not-stopped",
                    MaintenanceFindingSeverity.Residue,
                    "service remains available"),
                new MaintenanceFinding(
                    "wfp.owned-objects-present",
                    MaintenanceFindingSeverity.Residue,
                    "filters remain"),
            ]));

        var (exitCode, report) = await fixture.Create().ExecuteAsync(
            MaintenanceCommandKind.VerifyIdle);

        Assert.AreEqual(MaintenanceExitCodes.Conflict, exitCode);
        Assert.IsFalse(report.IsClean);
        Assert.IsTrue(report.Findings.Any(static finding =>
            finding.Code == "wfp.owned-objects-present"));
    }

    [TestMethod]
    public async Task InspectionFailureUsesPublicFailureExitCode()
    {
        var fixture = new OrchestratorFixture
        {
            InitialService = Service(MaintenanceServiceState.Stopped),
        };
        fixture.Inspections.Enqueue(new MaintenanceInspection(
            fixture.InitialService,
            false,
            false,
            [new MaintenanceFinding(
                "wfp.inspection-failed",
                MaintenanceFindingSeverity.Failure,
                "access denied")]));

        var (exitCode, report) = await fixture.Create().ExecuteAsync(
            MaintenanceCommandKind.Status);

        Assert.AreEqual(MaintenanceExitCodes.Failure, exitCode);
        Assert.IsFalse(report.IsClean);
    }

    [TestMethod]
    public async Task StatusUsesConflictExitCodeForExplicitConflict()
    {
        var fixture = new OrchestratorFixture
        {
            InitialService = Service(MaintenanceServiceState.Stopped),
        };
        fixture.Inspections.Enqueue(new MaintenanceInspection(
            fixture.InitialService,
            DnsCheckpointPresent: true,
            RecoveryJournalPresent: false,
            [new MaintenanceFinding(
                "dns.external-modification",
                MaintenanceFindingSeverity.Conflict,
                "external change preserved")]));

        var (exitCode, _) = await fixture.Create().ExecuteAsync(
            MaintenanceCommandKind.Status);

        Assert.AreEqual(MaintenanceExitCodes.Conflict, exitCode);
    }

    [TestMethod]
    public async Task InstallerCompatibilityUsesDocumentedLegacyExitCodes()
    {
        var exists = await MaintenanceCommand.RunAsync(["service-exists"]);
        Assert.IsTrue(exists is SetupMaintenanceExitCodes.Success
            or SetupMaintenanceExitCodes.ServiceDoesNotExist);

        var usage = await MaintenanceCommand.RunAsync(
            ["service-install", "--timeout-seconds", "1"]);
        Assert.AreEqual(SetupMaintenanceExitCodes.Usage, usage);

        var failure = await MaintenanceCommand.RunAsync(
            [
                "service-install",
                "--service-binary",
                @"Z:\definitely-missing\DuskFlowFence.Service.exe",
            ]);
        Assert.AreEqual(SetupMaintenanceExitCodes.Failure, failure);
    }

    [TestMethod]
    public async Task SetupStopFailsWhenStoppedServiceStillHasUnrecoveredResidue()
    {
        var fixture = new OrchestratorFixture
        {
            InitialService = Service(MaintenanceServiceState.Stopped),
            OfflineResult = new OfflineRecoveryResult(
            [
                new MaintenanceFinding(
                    "dns.restore-failed",
                    MaintenanceFindingSeverity.Failure,
                    "injected restore failure"),
            ]),
        };
        fixture.Inspections.Enqueue(DirtyInspection(fixture.InitialService));
        fixture.Inspections.Enqueue(DirtyInspection(fixture.InitialService));
        var safety = new SetupServiceSafetyCoordinator(fixture.Create());

        var exception = await Assert.ThrowsExactlyAsync<InvalidOperationException>(
            async () => await safety.StopRestoreAndVerifyCleanAsync());

        StringAssert.Contains(exception.Message, "did not verify clean");
        CollectionAssert.DoesNotContain(fixture.Events, "service.stop");
        CollectionAssert.Contains(fixture.Events, "offline.restore");
    }

    private static MaintenanceServiceSnapshot Service(MaintenanceServiceState state) =>
        new(state, CanStop: state == MaintenanceServiceState.Running, state.ToString());

    private static MaintenanceInspection DirtyInspection(
        MaintenanceServiceSnapshot service) =>
        new(
            service,
            DnsCheckpointPresent: true,
            RecoveryJournalPresent: true,
            [new MaintenanceFinding(
                "checkpoint.present",
                MaintenanceFindingSeverity.Residue,
                "checkpoint remains")]);

    private static MaintenanceInspection CleanInspection(
        MaintenanceServiceSnapshot service) =>
        new(service, false, false, []);

    private sealed class FakeAdministrator(bool isAdministrator) : IAdministratorProbe
    {
        public int ProbeCount { get; private set; }

        public bool IsAdministrator()
        {
            ProbeCount++;
            return isAdministrator;
        }
    }

    private sealed class OrchestratorFixture
    {
        internal List<string> Events { get; } = [];

        internal Queue<MaintenanceInspection> Inspections { get; } = new();

        internal MaintenanceServiceSnapshot InitialService { get; set; } =
            Service(MaintenanceServiceState.Stopped);

        internal MaintenanceServiceSnapshot StoppedService { get; set; } =
            Service(MaintenanceServiceState.Stopped);

        internal OfflineRecoveryResult OfflineResult { get; set; } =
            OfflineRecoveryResult.Clean;

        internal MaintenanceOrchestrator Create() => new(
            new FakeService(this),
            new FakeInspector(this),
            new FakeOffline(this));

        private sealed class FakeService(OrchestratorFixture owner) :
            IMaintenanceServiceController
        {
            public ValueTask<MaintenanceServiceSnapshot> InspectAsync(
                CancellationToken cancellationToken = default)
            {
                owner.Events.Add("service.inspect");
                return ValueTask.FromResult(owner.InitialService);
            }

            public ValueTask<MaintenanceServiceSnapshot> StopAndWaitAsync(
                TimeSpan timeout,
                CancellationToken cancellationToken = default)
            {
                owner.Events.Add("service.stop");
                return ValueTask.FromResult(owner.StoppedService);
            }
        }

        private sealed class FakeInspector(OrchestratorFixture owner) :
            IMaintenanceStateInspector
        {
            public ValueTask<MaintenanceInspection> InspectAsync(
                MaintenanceServiceSnapshot service,
                CancellationToken cancellationToken = default)
            {
                owner.Events.Add("state.inspect");
                return ValueTask.FromResult(owner.Inspections.Dequeue());
            }
        }

        private sealed class FakeOffline(OrchestratorFixture owner) :
            IOfflineRecoveryExecutor
        {
            public ValueTask<OfflineRecoveryResult> RestoreAsync(
                CancellationToken cancellationToken = default)
            {
                owner.Events.Add("offline.restore");
                return ValueTask.FromResult(owner.OfflineResult);
            }
        }
    }
}
