using System.Text;
using DuskFlowFence.V2rayN.Abstractions.Supervision;
using DuskFlowFence.V2rayN.V7.Supervision;

namespace DuskFlowFence.Tests.Unit.Supervision;

[TestClass]
public sealed class CoreBinarySwapTransactionTests
{
    [TestMethod]
    public async Task DurableGuardedSwapAndThreeWayRestoreRoundTrip()
    {
        using var files = await SwapFiles.CreateAsync("xray.exe").ConfigureAwait(false);
        var stages = new List<CoreBinarySwapStage>();

        var applied = await CoreBinarySwapTransaction.ApplyAsync(
            files.Plan,
            static (generation, _) => ValueTask.FromResult(new ArmingGuardReceipt(generation, true, DateTimeOffset.UtcNow)),
            Persist,
            CancellationToken.None).ConfigureAwait(false);

        CollectionAssert.AreEqual(files.ShimBytes, await File.ReadAllBytesAsync(files.CorePath).ConfigureAwait(false));
        CollectionAssert.AreEqual(files.BaselineBytes, await File.ReadAllBytesAsync(files.BackupPath).ConfigureAwait(false));

        var restored = await CoreBinarySwapTransaction.RestoreAsync(
            applied.JournalRecord,
            Persist,
            CancellationToken.None).ConfigureAwait(false);

        Assert.AreEqual(CoreBinaryRestoreStatus.Restored, restored.Status);
        CollectionAssert.AreEqual(files.BaselineBytes, await File.ReadAllBytesAsync(files.CorePath).ConfigureAwait(false));
        Assert.IsFalse(File.Exists(files.BackupPath));
        CollectionAssert.AreEqual(
            new[]
            {
                CoreBinarySwapStage.Prepared,
                CoreBinarySwapStage.Installed,
                CoreBinarySwapStage.RestorePrepared,
                CoreBinarySwapStage.Restored,
            },
            stages);
        return;

        ValueTask<CoreSwapJournalReceipt> Persist(CoreBinarySwapJournalRecord record, CancellationToken _)
        {
            stages.Add(record.Stage);
            return ValueTask.FromResult(new CoreSwapJournalReceipt(
                record.TransactionId,
                record.Stage,
                record.BaselineSha256,
                record.AppliedSha256,
                DurablyPersisted: true));
        }
    }

    [TestMethod]
    public async Task MissingGuardOrDurablePreparedRecordNeverMutatesCore()
    {
        using var files = await SwapFiles.CreateAsync("sing-box.exe", SupervisedCoreKind.SingBox).ConfigureAwait(false);
        var journalCalled = false;

        var guardFailure = await Assert.ThrowsAsync<CoreSupervisionException>(() =>
            CoreBinarySwapTransaction.ApplyAsync(
                files.Plan,
                static (generation, _) => ValueTask.FromResult(new ArmingGuardReceipt(generation, false, DateTimeOffset.UtcNow)),
                (_, _) =>
                {
                    journalCalled = true;
                    throw new InvalidOperationException();
                })).ConfigureAwait(false);

        Assert.AreEqual("arming_guard_not_confirmed", guardFailure.ErrorCode);
        Assert.IsFalse(journalCalled);
        CollectionAssert.AreEqual(files.BaselineBytes, await File.ReadAllBytesAsync(files.CorePath).ConfigureAwait(false));

        var journalFailure = await Assert.ThrowsAsync<CoreSupervisionException>(() =>
            CoreBinarySwapTransaction.ApplyAsync(
                files.Plan,
                static (generation, _) => ValueTask.FromResult(new ArmingGuardReceipt(generation, true, DateTimeOffset.UtcNow)),
                static (record, _) => ValueTask.FromResult(new CoreSwapJournalReceipt(
                    record.TransactionId,
                    record.Stage,
                    record.BaselineSha256,
                    record.AppliedSha256,
                    DurablyPersisted: false)))).ConfigureAwait(false);

        Assert.AreEqual("journal_not_durable", journalFailure.ErrorCode);
        CollectionAssert.AreEqual(files.BaselineBytes, await File.ReadAllBytesAsync(files.CorePath).ConfigureAwait(false));
        Assert.IsFalse(File.Exists(files.BackupPath));
    }

    [TestMethod]
    public async Task ExternalCoreUpdateIsReportedAndNeverOverwrittenDuringRestore()
    {
        using var files = await SwapFiles.CreateAsync("xray.exe").ConfigureAwait(false);
        var applied = await CoreBinarySwapTransaction.ApplyAsync(
            files.Plan,
            static (generation, _) => ValueTask.FromResult(new ArmingGuardReceipt(generation, true, DateTimeOffset.UtcNow)),
            Durable,
            CancellationToken.None).ConfigureAwait(false);
        var externalUpdate = Encoding.UTF8.GetBytes("external-core-update");
        await File.WriteAllBytesAsync(files.CorePath, externalUpdate).ConfigureAwait(false);

        var result = await CoreBinarySwapTransaction.RestoreAsync(
            applied.JournalRecord,
            Durable,
            CancellationToken.None).ConfigureAwait(false);

        Assert.AreEqual(CoreBinaryRestoreStatus.ExternalModificationConflict, result.Status);
        CollectionAssert.AreEqual(externalUpdate, await File.ReadAllBytesAsync(files.CorePath).ConfigureAwait(false));
        CollectionAssert.AreEqual(files.BaselineBytes, await File.ReadAllBytesAsync(files.BackupPath).ConfigureAwait(false));

        static ValueTask<CoreSwapJournalReceipt> Durable(CoreBinarySwapJournalRecord record, CancellationToken _)
        {
            return ValueTask.FromResult(new CoreSwapJournalReceipt(
                record.TransactionId,
                record.Stage,
                record.BaselineSha256,
                record.AppliedSha256,
                DurablyPersisted: true));
        }
    }

    private sealed class SwapFiles : IDisposable
    {
        private SwapFiles(
            string directory,
            string corePath,
            string shimPath,
            string backupPath,
            byte[] baselineBytes,
            byte[] shimBytes,
            CoreBinarySwapPlan plan)
        {
            Directory = directory;
            CorePath = corePath;
            ShimPath = shimPath;
            BackupPath = backupPath;
            BaselineBytes = baselineBytes;
            ShimBytes = shimBytes;
            Plan = plan;
        }

        public string Directory { get; }

        public string CorePath { get; }

        public string ShimPath { get; }

        public string BackupPath { get; }

        public byte[] BaselineBytes { get; }

        public byte[] ShimBytes { get; }

        public CoreBinarySwapPlan Plan { get; }

        public static async Task<SwapFiles> CreateAsync(
            string coreName,
            SupervisedCoreKind coreKind = SupervisedCoreKind.Xray)
        {
            var directory = Path.Combine(Path.GetTempPath(), "DuskFlowFence-SwapTests", Guid.NewGuid().ToString("N"));
            System.IO.Directory.CreateDirectory(directory);
            var corePath = Path.Combine(directory, coreName);
            var shimPath = Path.Combine(directory, "DuskFlowFence.CoreShim.exe");
            var backupPath = Path.Combine(directory, ".duskflowfence-original.exe");
            var baseline = Encoding.UTF8.GetBytes("baseline-core-binary");
            var shim = Encoding.UTF8.GetBytes("single-file-core-shim");
            await File.WriteAllBytesAsync(corePath, baseline).ConfigureAwait(false);
            await File.WriteAllBytesAsync(shimPath, shim).ConfigureAwait(false);
            var plan = new CoreBinarySwapPlan(
                Guid.NewGuid(),
                coreKind,
                "7.23.4.0",
                corePath,
                shimPath,
                backupPath,
                await CoreFileHash.Sha256Async(corePath).ConfigureAwait(false),
                await CoreFileHash.Sha256Async(shimPath).ConfigureAwait(false),
                GuardGeneration: 7);
            return new SwapFiles(directory, corePath, shimPath, backupPath, baseline, shim, plan);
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
}
