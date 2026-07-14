using System.Collections.Immutable;
using DuskFlowFence.Maintenance;

namespace DuskFlowFence.Tests.Integration.Maintenance;

[TestClass]
public sealed class OfflineRecoveryExecutorTests
{
    private static readonly string[] WfpBlockedOrder =
        ["runtime.load", "wfp.inspect", "runtime.conflict"];

    private static readonly string[] ConflictOrder =
    [
        "runtime.load",
        "wfp.inspect",
        "runtime.recovering",
        "process.restore",
        "core.restore",
        "artifact.restore",
        "dns.restore",
        "wfp.inspect",
        "runtime.conflict",
    ];

    private static readonly string[] CleanOrder =
    [
        "runtime.load",
        "wfp.inspect",
        "runtime.recovering",
        "process.restore",
        "core.restore",
        "artifact.restore",
        "dns.restore",
        "wfp.inspect",
        "runtime.restored-delete",
    ];

    [TestMethod]
    public async Task ActiveWfpObjectStopsBeforeDnsCheckpointIsRead()
    {
        var fixture = new ExecutorFixture
        {
            WfpResult = Conflict("wfp.active"),
        };

        var result = await fixture.Create().RestoreAsync();

        Assert.IsTrue(result.HasConflict);
        CollectionAssert.AreEqual(
            WfpBlockedOrder,
            fixture.Events);
        Assert.AreEqual(0, fixture.DnsCallCount);
        Assert.IsFalse(fixture.JournalDeleted);
    }

    [TestMethod]
    public async Task DnsConflictKeepsRuntimeJournalAndDnsCheckpoint()
    {
        var fixture = new ExecutorFixture
        {
            DnsResult = Conflict("dns.external-modification"),
        };

        var result = await fixture.Create().RestoreAsync();

        Assert.IsTrue(result.HasConflict);
        Assert.IsFalse(fixture.JournalDeleted);
        Assert.IsFalse(fixture.DnsCheckpointDeleted);
        CollectionAssert.AreEqual(
            ConflictOrder,
            fixture.Events);
    }

    [TestMethod]
    public async Task CleanRecoveryDeletesJournalOnlyAfterDnsCompletes()
    {
        var fixture = new ExecutorFixture();

        var result = await fixture.Create().RestoreAsync();

        Assert.IsFalse(result.HasConflict);
        Assert.IsFalse(result.HasFailure);
        Assert.IsTrue(fixture.JournalDeleted);
        CollectionAssert.AreEqual(
            CleanOrder,
            fixture.Events);
    }

    [TestMethod]
    public async Task ProcessIdentityConflictStopsBeforeFileOrDnsMutation()
    {
        var fixture = new ExecutorFixture
        {
            ProcessResult = Conflict("process.identity-conflict"),
        };

        var result = await fixture.Create().RestoreAsync();

        Assert.IsTrue(result.HasConflict);
        Assert.AreEqual(0, fixture.DnsCallCount);
        CollectionAssert.DoesNotContain(fixture.Events, "core.restore");
        CollectionAssert.DoesNotContain(fixture.Events, "artifact.restore");
        CollectionAssert.DoesNotContain(fixture.Events, "dns.restore");
        Assert.IsFalse(fixture.JournalDeleted);
    }

    private static ComponentRecoveryResult Conflict(string code) => new(
    [
        new MaintenanceFinding(
            code,
            MaintenanceFindingSeverity.Conflict,
            "conflict"),
    ]);

    private sealed class ExecutorFixture
    {
        internal List<string> Events { get; } = [];

        internal ComponentRecoveryResult WfpResult { get; set; } =
            ComponentRecoveryResult.Clean;

        internal ComponentRecoveryResult DnsResult { get; set; } =
            ComponentRecoveryResult.Clean;

        internal ComponentRecoveryResult ProcessResult { get; set; } =
            ComponentRecoveryResult.Clean;

        internal int DnsCallCount { get; set; }

        internal bool DnsCheckpointDeleted { get; set; }

        internal bool JournalDeleted { get; set; }

        internal OfflineRecoveryExecutor Create() => new(
            new FakeRuntime(this),
            new FakeWfp(this),
            new FakeProcesses(this),
            new FakeCore(this),
            new FakeArtifacts(this),
            new FakeDns(this));

        private sealed class FakeRuntime(ExecutorFixture owner) :
            IOfflineRuntimeCheckpointStore
        {
            public ValueTask<OfflineRuntimeRecoveryPlan> LoadAsync(
                CancellationToken cancellationToken = default)
            {
                owner.Events.Add("runtime.load");
                return ValueTask.FromResult(new OfflineRuntimeRecoveryPlan(
                    JournalPresent: true,
                    PreflightFindings: [],
                    RecordedWfpFilterIds: [42],
                    Processes: [],
                    CoreSwap: null,
                    CoreShimSession: null,
                    ManagedArtifacts: []));
            }

            public ValueTask MarkRecoveringAsync(
                CancellationToken cancellationToken = default)
            {
                owner.Events.Add("runtime.recovering");
                return ValueTask.CompletedTask;
            }

            public ValueTask PersistCoreSwapAsync(
                CoreSwapRecoveryRecord record,
                CancellationToken cancellationToken = default) =>
                ValueTask.CompletedTask;

            public ValueTask MarkConflictAsync(
                string code,
                CancellationToken cancellationToken = default)
            {
                owner.Events.Add("runtime.conflict");
                return ValueTask.CompletedTask;
            }

            public ValueTask MarkRestoredAndDeleteAsync(
                CancellationToken cancellationToken = default)
            {
                owner.Events.Add("runtime.restored-delete");
                owner.JournalDeleted = true;
                return ValueTask.CompletedTask;
            }
        }

        private sealed class FakeWfp(ExecutorFixture owner) : IOwnedWfpObjectInspector
        {
            public ValueTask<ComponentRecoveryResult> VerifyAbsentAsync(
                IReadOnlyCollection<ulong> recordedFilterIds,
                CancellationToken cancellationToken = default)
            {
                owner.Events.Add("wfp.inspect");
                return ValueTask.FromResult(owner.WfpResult);
            }
        }

        private sealed class FakeProcesses(ExecutorFixture owner) : IRecordedProcessCleaner
        {
            public ValueTask<ComponentRecoveryResult> RestoreAsync(
                IReadOnlyCollection<RecordedProcessIdentity> processes,
                CancellationToken cancellationToken = default)
            {
                owner.Events.Add("process.restore");
                return ValueTask.FromResult(owner.ProcessResult);
            }
        }

        private sealed class FakeCore(ExecutorFixture owner) : ICoreSwapRestorer
        {
            public ValueTask<ComponentRecoveryResult> RestoreAsync(
                CoreSwapRecoveryRecord? record,
                Func<CoreSwapRecoveryRecord, CancellationToken, ValueTask> persist,
                CancellationToken cancellationToken = default)
            {
                owner.Events.Add("core.restore");
                return ValueTask.FromResult(ComponentRecoveryResult.Clean);
            }
        }

        private sealed class FakeArtifacts(ExecutorFixture owner) : IManagedArtifactCleaner
        {
            public ValueTask<ComponentRecoveryResult> RestoreAsync(
                IReadOnlyCollection<ManagedHashArtifact> artifacts,
                CancellationToken cancellationToken = default)
            {
                owner.Events.Add("artifact.restore");
                return ValueTask.FromResult(ComponentRecoveryResult.Clean);
            }
        }

        private sealed class FakeDns(ExecutorFixture owner) : IDnsCheckpointRestorer
        {
            public ValueTask<ComponentRecoveryResult> RestoreAsync(
                CancellationToken cancellationToken = default)
            {
                owner.Events.Add("dns.restore");
                owner.DnsCallCount++;
                owner.DnsCheckpointDeleted = !owner.DnsResult.HasConflict
                    && !owner.DnsResult.HasFailure;
                return ValueTask.FromResult(owner.DnsResult);
            }
        }
    }
}
