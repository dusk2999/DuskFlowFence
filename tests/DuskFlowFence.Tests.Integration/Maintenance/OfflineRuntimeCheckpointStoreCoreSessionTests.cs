using System.Collections.Immutable;
using System.Security.Cryptography;
using DuskFlowFence.Maintenance;
using DuskFlowFence.Recovery;
using DuskFlowFence.Recovery.Windows;
using DuskFlowFence.V2rayN.Abstractions.Supervision;

namespace DuskFlowFence.Tests.Integration.Maintenance;

[TestClass]
public sealed class OfflineRuntimeCheckpointStoreCoreSessionTests
{
    private const string Hash =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    [TestMethod]
    public async Task PreparedStateBecomesHashVerifiedOfflineCleanupArtifact()
    {
        using var files = TestFiles.Create();
        var sessionPath = CoreShimSessionFile.GetPath(files.CorePath);
        var journal = CreateJournal(
            files.CorePath,
            new CoreShimSessionFileRecoveryState(
                sessionPath,
                AppliedSha256: null,
                Generation: 9)
            {
                Stage = CoreShimSessionFileRecoveryStage.Prepared,
                ExpectedSha256 = Hash,
            });
        var store = new WindowsOfflineRuntimeCheckpointStore(
            new FakeRecoveryStore(journal),
            new NoOpAccessValidator(),
            files.JournalPath);

        var plan = await store.LoadAsync();

        Assert.IsNotNull(plan.CoreShimSession);
        Assert.AreEqual(sessionPath, plan.CoreShimSession.Path);
        Assert.AreEqual(Hash, plan.CoreShimSession.AppliedSha256);
        Assert.IsFalse(plan.PreflightFindings.Any(static finding =>
            finding.Severity == MaintenanceFindingSeverity.Conflict));
    }

    [TestMethod]
    public async Task CoreSwapOnlyOrphanIsConflictAndIsNeverGivenToFileCleaner()
    {
        using var files = TestFiles.Create();
        var sessionPath = CoreShimSessionFile.GetPath(files.CorePath);
        await File.WriteAllTextAsync(sessionPath, "untracked");
        var journal = CreateJournal(files.CorePath, session: null);
        var store = new WindowsOfflineRuntimeCheckpointStore(
            new FakeRecoveryStore(journal),
            new NoOpAccessValidator(),
            files.JournalPath);

        var plan = await store.LoadAsync();

        Assert.IsNull(plan.CoreShimSession);
        Assert.IsTrue(plan.PreflightFindings.Any(static finding =>
            finding.Code == "core-shim.session-untracked"
            && finding.Severity == MaintenanceFindingSeverity.Conflict));
        Assert.AreEqual("untracked", await File.ReadAllTextAsync(sessionPath));
    }

    [TestMethod]
    public async Task InspectorReportsPreparedHashDriftAsConflict()
    {
        using var files = TestFiles.Create();
        var sessionPath = CoreShimSessionFile.GetPath(files.CorePath);
        await File.WriteAllTextAsync(sessionPath, "third-party-change");
        var journal = CreateJournal(
            files.CorePath,
            new CoreShimSessionFileRecoveryState(sessionPath, null, 10)
            {
                Stage = CoreShimSessionFileRecoveryStage.Prepared,
                ExpectedSha256 = Hash,
            });

        var finding = WindowsMaintenanceStateInspector.InspectCoreShimSessionFile(journal);

        Assert.IsNotNull(finding);
        Assert.AreEqual(MaintenanceFindingSeverity.Conflict, finding.Severity);
        Assert.AreEqual("core-shim.session-external-modification", finding.Code);
        Assert.AreEqual("third-party-change", await File.ReadAllTextAsync(sessionPath));
    }

    [TestMethod]
    public async Task InspectorReportsHashMatchingPreparedFileAsRecoverableResidue()
    {
        using var files = TestFiles.Create();
        var sessionPath = CoreShimSessionFile.GetPath(files.CorePath);
        await File.WriteAllTextAsync(sessionPath, "owned-session");
        var expectedHash = Convert.ToHexString(
            SHA256.HashData(await File.ReadAllBytesAsync(sessionPath)));
        var journal = CreateJournal(
            files.CorePath,
            new CoreShimSessionFileRecoveryState(sessionPath, null, 11)
            {
                Stage = CoreShimSessionFileRecoveryStage.Prepared,
                ExpectedSha256 = expectedHash,
            });

        var finding = WindowsMaintenanceStateInspector.InspectCoreShimSessionFile(journal);

        Assert.IsNotNull(finding);
        Assert.AreEqual(MaintenanceFindingSeverity.Residue, finding.Severity);
        Assert.AreEqual("core-shim.session-present", finding.Code);
    }

    private static RecoveryJournal CreateJournal(
        string corePath,
        CoreShimSessionFileRecoveryState? session)
    {
        var baseline = new ProtectionBaseline(
            ImmutableArray<DnsBaselineEntry>.Empty,
            ImmutableArray<RouteBaselineEntry>.Empty,
            new V2rayNRuntimeBaseline(
                Path.GetFullPath("v2rayN.exe"),
                "7.23.4",
                "Xray",
                string.Empty,
                string.Empty)
            {
                GeneratedConfigurationCaptured = false,
            });
        return RecoveryJournal.Create(baseline) with
        {
            Applied = AppliedProtectionState.Empty with
            {
                CoreBinarySwap = new CoreBinarySwapRecoveryState(
                    Guid.NewGuid(),
                    "Xray",
                    "7.23.4",
                    corePath,
                    corePath + ".backup.exe",
                    Hash,
                    Hash,
                    "Installed",
                    DateTimeOffset.UtcNow,
                    Hash),
                CoreShimSessionFile = session,
            },
        };
    }

    private sealed class FakeRecoveryStore(RecoveryJournal journal) : IRecoveryJournalStore
    {
        public ValueTask<RecoveryJournal?> LoadAsync(
            CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<RecoveryJournal?>(journal);

        public ValueTask CreateAsync(
            RecoveryJournal value,
            CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public ValueTask<RecoveryJournal> AppendEventAsync(
            Guid transactionId,
            ulong expectedRevision,
            RecoveryEventKind eventKind,
            RecoveryStage nextStage,
            string code,
            AppliedProtectionState? applied = null,
            CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public ValueTask DeleteRestoredAsync(
            Guid transactionId,
            ulong expectedRevision,
            CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
    }

    private sealed class NoOpAccessValidator : IProtectedFileAccessValidator
    {
        public void Validate(string path)
        {
        }
    }

    private sealed class TestFiles : IDisposable
    {
        private TestFiles(string directory)
        {
            Directory = directory;
            CorePath = Path.Combine(directory, "xray.exe");
            JournalPath = Path.Combine(directory, "recovery.json");
            File.WriteAllBytes(CorePath, "core"u8.ToArray());
            File.WriteAllText(JournalPath, "journal-present");
        }

        internal string Directory { get; }

        internal string CorePath { get; }

        internal string JournalPath { get; }

        internal static TestFiles Create()
        {
            var directory = Path.Combine(
                Path.GetTempPath(),
                "DuskFlowFence-OfflineCoreSessionTests",
                Guid.NewGuid().ToString("N"));
            System.IO.Directory.CreateDirectory(directory);
            return new TestFiles(directory);
        }

        public void Dispose()
        {
            System.IO.Directory.Delete(Directory, recursive: true);
        }
    }
}
