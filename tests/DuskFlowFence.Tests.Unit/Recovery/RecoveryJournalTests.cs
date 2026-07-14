using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using DuskFlowFence.Recovery;

namespace DuskFlowFence.Tests.Unit.Recovery;

[TestClass]
public sealed class RecoveryJournalTests
{
    [TestMethod]
    public async Task JournalMustExistBeforeFirstProtectionMutation()
    {
        using var directory = new TemporaryDirectory();
        var protector = new RecordingFileProtector();
        await using var store = new AtomicRecoveryJournalStore(
            Path.Combine(directory.Path, "recovery.json"),
            protector);
        var journal = RecoveryJournal.Create(CreateBaseline());

        await store.CreateAsync(journal);

        var loaded = await store.LoadAsync();
        Assert.IsNotNull(loaded);
        Assert.AreEqual(RecoveryStage.BaselineCaptured, loaded.Stage);
        Assert.AreEqual(journal.TransactionId, loaded.TransactionId);
        Assert.HasCount(1, protector.ProtectedPaths);
    }

    [TestMethod]
    public async Task ExistingUnfinishedJournalCannotBeOverwritten()
    {
        using var directory = new TemporaryDirectory();
        await using var store = new AtomicRecoveryJournalStore(
            Path.Combine(directory.Path, "recovery.json"),
            new RecordingFileProtector());
        await store.CreateAsync(RecoveryJournal.Create(CreateBaseline()));

        await Assert.ThrowsExactlyAsync<RecoveryJournalException>(async () =>
        {
            await store.CreateAsync(RecoveryJournal.Create(CreateBaseline()));
        });
    }

    [TestMethod]
    public async Task OptimisticRevisionRejectsStaleWriter()
    {
        using var directory = new TemporaryDirectory();
        await using var store = new AtomicRecoveryJournalStore(
            Path.Combine(directory.Path, "recovery.json"),
            new RecordingFileProtector());
        var journal = RecoveryJournal.Create(CreateBaseline());
        await store.CreateAsync(journal);
        var updated = await store.AppendEventAsync(
            journal.TransactionId,
            0,
            RecoveryEventKind.StageChanged,
            RecoveryStage.ArmingGuardInstalled,
            "guard-installed");

        await Assert.ThrowsExactlyAsync<RecoveryJournalException>(async () =>
        {
            await store.AppendEventAsync(
                journal.TransactionId,
                0,
                RecoveryEventKind.StageChanged,
                RecoveryStage.HelpersStarted,
                "stale-update");
        });
        Assert.AreEqual<ulong>(1, updated.Revision);
    }

    [TestMethod]
    public async Task SameStageEventCanPersistAppliedArtifactsBeforeMutation()
    {
        using var directory = new TemporaryDirectory();
        await using var store = new AtomicRecoveryJournalStore(
            Path.Combine(directory.Path, "recovery.json"),
            new RecordingFileProtector());
        var journal = RecoveryJournal.Create(CreateBaseline());
        await store.CreateAsync(journal);
        var artifactPath = Path.Combine(directory.Path, "patched.json");
        var applied = new AppliedProtectionState(
            [
                new ManagedArtifact(
                    artifactPath,
                    Convert.ToHexString(SHA256.HashData("patched"u8.ToArray())),
                    "patched-runtime-configuration"),
            ],
            [],
            null,
            true);

        var updated = await store.AppendEventAsync(
            journal.TransactionId,
            0,
            RecoveryEventKind.ManagedArtifactCreated,
            RecoveryStage.BaselineCaptured,
            "artifact-recorded",
            applied);

        Assert.AreEqual(RecoveryStage.BaselineCaptured, updated.Stage);
        Assert.HasCount(2, updated.Events);
        Assert.HasCount(1, updated.Applied.ManagedArtifacts);
    }

    [TestMethod]
    public async Task PreparedCoreShimSessionIdentityRoundTripsDurably()
    {
        using var directory = new TemporaryDirectory();
        await using var store = new AtomicRecoveryJournalStore(
            Path.Combine(directory.Path, "recovery.json"),
            new RecordingFileProtector());
        var journal = RecoveryJournal.Create(CreateBaseline());
        await store.CreateAsync(journal);
        var expectedHash = Convert.ToHexString(SHA256.HashData("session"u8.ToArray()));
        var applied = journal.Applied with
        {
            CoreShimSessionFile = new CoreShimSessionFileRecoveryState(
                Path.GetFullPath("xray.exe.duskflowfence-session.json"),
                AppliedSha256: null,
                Generation: 42)
            {
                Stage = CoreShimSessionFileRecoveryStage.Prepared,
                ExpectedSha256 = expectedHash,
            },
        };

        await store.AppendEventAsync(
            journal.TransactionId,
            journal.Revision,
            RecoveryEventKind.ManagedArtifactCreated,
            journal.Stage,
            "core-session-file-prepared",
            applied);

        var loaded = await store.LoadAsync();
        Assert.IsNotNull(loaded?.Applied.CoreShimSessionFile);
        Assert.AreEqual(
            CoreShimSessionFileRecoveryStage.Prepared,
            loaded.Applied.CoreShimSessionFile.Stage);
        Assert.AreEqual(expectedHash, loaded.Applied.CoreShimSessionFile.RecoverySha256);
    }

    [TestMethod]
    public async Task LegacyAppliedCoreShimSessionWithoutAdditiveFieldsStillLoads()
    {
        using var directory = new TemporaryDirectory();
        var journalPath = Path.Combine(directory.Path, "recovery.json");
        await using var store = new AtomicRecoveryJournalStore(
            journalPath,
            new RecordingFileProtector());
        var journal = RecoveryJournal.Create(CreateBaseline());
        await store.CreateAsync(journal);
        var appliedHash = Convert.ToHexString(SHA256.HashData("legacy"u8.ToArray()));
        var applied = journal.Applied with
        {
            CoreShimSessionFile = new CoreShimSessionFileRecoveryState(
                Path.GetFullPath("xray.exe.duskflowfence-session.json"),
                appliedHash,
                41),
        };
        await store.AppendEventAsync(
            journal.TransactionId,
            journal.Revision,
            RecoveryEventKind.ManagedArtifactCreated,
            journal.Stage,
            "legacy-core-session-file-created",
            applied);

        var root = JsonNode.Parse(await File.ReadAllTextAsync(journalPath))!.AsObject();
        var session = root["applied"]!["coreShimSessionFile"]!.AsObject();
        session.Remove("stage");
        session.Remove("expectedSha256");
        await File.WriteAllTextAsync(journalPath, root.ToJsonString());

        var loaded = await store.LoadAsync();
        Assert.IsNotNull(loaded?.Applied.CoreShimSessionFile);
        Assert.IsNull(loaded.Applied.CoreShimSessionFile.Stage);
        Assert.AreEqual(appliedHash, loaded.Applied.CoreShimSessionFile.RecoverySha256);
    }

    [TestMethod]
    public void PreparedCoreShimSessionRejectsAnAppliedHash()
    {
        var hash = Convert.ToHexString(SHA256.HashData("invalid"u8.ToArray()));
        var journal = RecoveryJournal.Create(CreateBaseline()) with
        {
            Applied = AppliedProtectionState.Empty with
            {
                CoreShimSessionFile = new CoreShimSessionFileRecoveryState(
                    Path.GetFullPath("xray.exe.duskflowfence-session.json"),
                    hash,
                    1)
                {
                    Stage = CoreShimSessionFileRecoveryStage.Prepared,
                    ExpectedSha256 = hash,
                },
            },
        };

        Assert.ThrowsExactly<RecoveryJournalException>(() =>
            RecoveryJournalValidation.EnsureValid(journal));
    }

    [TestMethod]
    public async Task JournalCanOnlyBeDeletedAfterRecordedRestore()
    {
        using var directory = new TemporaryDirectory();
        var path = Path.Combine(directory.Path, "recovery.json");
        await using var store = new AtomicRecoveryJournalStore(
            path,
            new RecordingFileProtector());
        var journal = RecoveryJournal.Create(CreateBaseline());
        await store.CreateAsync(journal);
        var recovering = await store.AppendEventAsync(
            journal.TransactionId,
            0,
            RecoveryEventKind.StageChanged,
            RecoveryStage.Recovering,
            "recovery-started");

        await Assert.ThrowsExactlyAsync<RecoveryJournalException>(async () =>
        {
            await store.DeleteRestoredAsync(
                journal.TransactionId,
                recovering.Revision);
        });

        var restored = await store.AppendEventAsync(
            journal.TransactionId,
            recovering.Revision,
            RecoveryEventKind.RestoreActionCompleted,
            RecoveryStage.Restored,
            "restore-verified");
        await store.DeleteRestoredAsync(journal.TransactionId, restored.Revision);
        Assert.IsFalse(File.Exists(path));
    }

    [TestMethod]
    public void ThreeWayRestorePreservesExternalChange()
    {
        var restore = ThreeWayRestore.Decide(
            "dhcp",
            "127.0.0.1",
            "user-new-dns");

        Assert.AreEqual(
            ThreeWayRestoreAction.PreserveCurrentAndReportConflict,
            restore.Action);
    }

    [TestMethod]
    public void ThreeWayRestoreRestoresOnlyOurAppliedValue()
    {
        var restore = ThreeWayRestore.Decide(
            "dhcp",
            "127.0.0.1",
            "127.0.0.1");

        Assert.AreEqual(ThreeWayRestoreAction.RestoreBaseline, restore.Action);
    }

    private static ProtectionBaseline CreateBaseline()
    {
        return new ProtectionBaseline(
            [
                new DnsBaselineEntry(
                    Guid.NewGuid(),
                    true,
                    [],
                    [],
                    true,
                    false),
            ],
            ImmutableArray<RouteBaselineEntry>.Empty,
            new V2rayNRuntimeBaseline(
                Path.GetFullPath("v2rayN.exe"),
                "7.23.4",
                "sing-box",
                Path.GetFullPath("config.json"),
                Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("generated")))));
    }

    private sealed class RecordingFileProtector : IJournalFileProtector
    {
        public List<string> ProtectedPaths { get; } = [];

        public void Protect(string path)
        {
            Assert.IsTrue(File.Exists(path));
            ProtectedPaths.Add(path);
        }
    }

    private sealed class TemporaryDirectory : IDisposable
    {
        public TemporaryDirectory()
        {
            Path = System.IO.Path.Combine(
                System.IO.Path.GetTempPath(),
                $"DuskFlowFence-Recovery-{Guid.NewGuid():N}");
            Directory.CreateDirectory(Path);
        }

        public string Path { get; }

        public void Dispose()
        {
            Directory.Delete(Path, recursive: true);
        }
    }
}
