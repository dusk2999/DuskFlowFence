using DuskFlowFence.V2rayN.Abstractions.Supervision;

namespace DuskFlowFence.V2rayN.V7.Supervision;

public static class CoreBinarySwapTransaction
{
    public static async Task<CoreBinarySwapApplyResult> ApplyAsync(
        CoreBinarySwapPlan plan,
        ConfirmArmingGuardCallback confirmGuard,
        PersistCoreSwapJournalCallback persistJournal,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(confirmGuard);
        ArgumentNullException.ThrowIfNull(persistJournal);

        var validated = await ValidatePlanAsync(plan, cancellationToken).ConfigureAwait(false);
        var guardReceipt = await confirmGuard(plan.GuardGeneration, cancellationToken).ConfigureAwait(false);
        if (!guardReceipt.Confirmed || guardReceipt.Generation != plan.GuardGeneration)
        {
            throw new CoreSupervisionException("arming_guard_not_confirmed", "The Arming guard was not confirmed for the current generation.");
        }

        var stagePath = validated.CorePath + ".dff-stage-" + plan.TransactionId.ToString("N") + ".tmp";
        try
        {
            File.Copy(validated.ShimSourcePath, stagePath, overwrite: false);
            var stagedHash = await CoreFileHash.Sha256Async(stagePath, cancellationToken).ConfigureAwait(false);
            if (!CoreFileHash.Equals(stagedHash, plan.AppliedSha256))
            {
                throw new CoreSupervisionException("shim_stage_hash_mismatch", "The staged CoreShim hash does not match the approved hash.");
            }

            var prepared = CreateRecord(plan, validated, CoreBinarySwapStage.Prepared);
            var preparedReceipt = await persistJournal(prepared, cancellationToken).ConfigureAwait(false);
            ValidateJournalReceipt(prepared, preparedReceipt);

            var currentHash = await CoreFileHash.Sha256Async(validated.CorePath, cancellationToken).ConfigureAwait(false);
            if (!CoreFileHash.Equals(currentHash, plan.BaselineSha256))
            {
                throw new CoreBinarySwapConflictException("The core changed after the durable recovery record was written.");
            }

            File.Replace(stagePath, validated.CorePath, validated.BackupPath, ignoreMetadataErrors: false);

            var appliedHash = await CoreFileHash.Sha256Async(validated.CorePath, cancellationToken).ConfigureAwait(false);
            var backupHash = await CoreFileHash.Sha256Async(validated.BackupPath, cancellationToken).ConfigureAwait(false);
            if (!CoreFileHash.Equals(appliedHash, plan.AppliedSha256)
                || !CoreFileHash.Equals(backupHash, plan.BaselineSha256))
            {
                throw new CoreBinarySwapConflictException("The atomic core replacement did not produce the recorded hashes.");
            }

            var installed = CreateRecord(plan, validated, CoreBinarySwapStage.Installed, appliedHash);
            try
            {
                var installedReceipt = await persistJournal(installed, cancellationToken).ConfigureAwait(false);
                ValidateJournalReceipt(installed, installedReceipt);
            }
            catch
            {
                await RollBackAppliedCoreAsync(plan, validated, persistJournal).ConfigureAwait(false);
                throw;
            }

            return new CoreBinarySwapApplyResult(installed);
        }
        finally
        {
            TryDeleteOwnedStage(stagePath);
        }
    }

    public static async Task<CoreBinaryRestoreResult> RestoreAsync(
        CoreBinarySwapJournalRecord installedRecord,
        PersistCoreSwapJournalCallback persistJournal,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(installedRecord);
        ArgumentNullException.ThrowIfNull(persistJournal);

        ValidateJournalRecord(installedRecord);
        var corePath = Path.GetFullPath(installedRecord.CorePath);
        var backupPath = Path.GetFullPath(installedRecord.BackupPath);
        string? currentHash = null;
        if (File.Exists(corePath))
        {
            currentHash = await CoreFileHash.Sha256Async(corePath, cancellationToken).ConfigureAwait(false);
        }

        if (currentHash is not null && CoreFileHash.Equals(currentHash, installedRecord.BaselineSha256))
        {
            return new CoreBinaryRestoreResult(CoreBinaryRestoreStatus.AlreadyBaseline, currentHash);
        }

        if (currentHash is null || !CoreFileHash.Equals(currentHash, installedRecord.AppliedSha256))
        {
            return new CoreBinaryRestoreResult(CoreBinaryRestoreStatus.ExternalModificationConflict, currentHash);
        }

        if (!File.Exists(backupPath))
        {
            return new CoreBinaryRestoreResult(CoreBinaryRestoreStatus.MissingBackupConflict, currentHash);
        }

        var backupHash = await CoreFileHash.Sha256Async(backupPath, cancellationToken).ConfigureAwait(false);
        if (!CoreFileHash.Equals(backupHash, installedRecord.BaselineSha256))
        {
            return new CoreBinaryRestoreResult(CoreBinaryRestoreStatus.MissingBackupConflict, currentHash);
        }

        var restorePrepared = installedRecord with
        {
            Stage = CoreBinarySwapStage.RestorePrepared,
            WrittenAtUtc = DateTimeOffset.UtcNow,
            CurrentSha256 = currentHash,
        };
        ValidateJournalReceipt(
            restorePrepared,
            await persistJournal(restorePrepared, cancellationToken).ConfigureAwait(false));

        currentHash = await CoreFileHash.Sha256Async(corePath, cancellationToken).ConfigureAwait(false);
        backupHash = await CoreFileHash.Sha256Async(backupPath, cancellationToken).ConfigureAwait(false);
        if (!CoreFileHash.Equals(currentHash, installedRecord.AppliedSha256)
            || !CoreFileHash.Equals(backupHash, installedRecord.BaselineSha256))
        {
            return new CoreBinaryRestoreResult(CoreBinaryRestoreStatus.ExternalModificationConflict, currentHash);
        }

        File.Replace(backupPath, corePath, destinationBackupFileName: null, ignoreMetadataErrors: false);
        var restoredHash = await CoreFileHash.Sha256Async(corePath, cancellationToken).ConfigureAwait(false);
        if (!CoreFileHash.Equals(restoredHash, installedRecord.BaselineSha256))
        {
            throw new CoreBinarySwapConflictException("The restored core does not match the recorded baseline hash.");
        }

        var restored = installedRecord with
        {
            Stage = CoreBinarySwapStage.Restored,
            WrittenAtUtc = DateTimeOffset.UtcNow,
            CurrentSha256 = restoredHash,
        };
        ValidateJournalReceipt(
            restored,
            await persistJournal(restored, cancellationToken).ConfigureAwait(false));

        return new CoreBinaryRestoreResult(CoreBinaryRestoreStatus.Restored, restoredHash);
    }

    private static async Task<ValidatedPlan> ValidatePlanAsync(
        CoreBinarySwapPlan plan,
        CancellationToken cancellationToken)
    {
        if (plan.TransactionId == Guid.Empty
            || plan.GuardGeneration <= 0
            || !CoreFileHash.IsSha256(plan.BaselineSha256)
            || !CoreFileHash.IsSha256(plan.AppliedSha256)
            || !V2rayN7234Compatibility.IsSupportedFileVersion(plan.ObservedV2rayNFileVersion))
        {
            throw new CoreSupervisionException("invalid_swap_plan", "The core binary swap plan is invalid or unsupported.");
        }

        var corePath = ValidateRegularFile(plan.CorePath, ".exe");
        var shimPath = ValidateRegularFile(plan.ShimSourcePath, ".exe");
        var backupPath = Path.GetFullPath(plan.BackupPath);
        var coreDirectory = Path.GetDirectoryName(corePath)!;

        var validCoreName = plan.CoreKind switch
        {
            SupervisedCoreKind.Xray => string.Equals(Path.GetFileName(corePath), "xray.exe", StringComparison.OrdinalIgnoreCase),
            SupervisedCoreKind.SingBox => string.Equals(Path.GetFileName(corePath), "sing-box.exe", StringComparison.OrdinalIgnoreCase)
                || string.Equals(Path.GetFileName(corePath), "sing-box-client.exe", StringComparison.OrdinalIgnoreCase),
            _ => false,
        };

        if (!validCoreName
            || !PathEquals(Path.GetDirectoryName(backupPath)!, coreDirectory)
            || !string.Equals(Path.GetExtension(backupPath), ".exe", StringComparison.OrdinalIgnoreCase)
            || PathEquals(corePath, shimPath)
            || PathEquals(corePath, backupPath)
            || PathEquals(shimPath, backupPath)
            || File.Exists(backupPath)
            || !string.Equals(Path.GetPathRoot(corePath), Path.GetPathRoot(shimPath), StringComparison.OrdinalIgnoreCase))
        {
            throw new CoreSupervisionException("invalid_swap_paths", "The core binary swap paths are not safe for an atomic replacement.");
        }

        var baselineHash = await CoreFileHash.Sha256Async(corePath, cancellationToken).ConfigureAwait(false);
        var shimHash = await CoreFileHash.Sha256Async(shimPath, cancellationToken).ConfigureAwait(false);
        if (!CoreFileHash.Equals(baselineHash, plan.BaselineSha256)
            || !CoreFileHash.Equals(shimHash, plan.AppliedSha256))
        {
            throw new CoreSupervisionException("swap_hash_mismatch", "A core binary swap input hash does not match the plan.");
        }

        return new ValidatedPlan(corePath, shimPath, backupPath);
    }

    private static CoreBinarySwapJournalRecord CreateRecord(
        CoreBinarySwapPlan plan,
        ValidatedPlan validated,
        CoreBinarySwapStage stage,
        string? currentHash = null)
    {
        return new CoreBinarySwapJournalRecord(
            plan.TransactionId,
            plan.CoreKind,
            CoreSupervisionProtocol.SupportedV2rayNVersion,
            validated.CorePath,
            validated.BackupPath,
            plan.BaselineSha256,
            plan.AppliedSha256,
            stage,
            DateTimeOffset.UtcNow,
            currentHash);
    }

    private static void ValidateJournalReceipt(
        CoreBinarySwapJournalRecord record,
        CoreSwapJournalReceipt receipt)
    {
        if (!receipt.DurablyPersisted
            || receipt.TransactionId != record.TransactionId
            || receipt.Stage != record.Stage
            || !CoreFileHash.Equals(receipt.BaselineSha256, record.BaselineSha256)
            || !CoreFileHash.Equals(receipt.AppliedSha256, record.AppliedSha256))
        {
            throw new CoreSupervisionException("journal_not_durable", "The recovery journal did not confirm the exact durable core swap record.");
        }
    }

    private static void ValidateJournalRecord(CoreBinarySwapJournalRecord record)
    {
        V2rayN7234Compatibility.RequireCanonicalVersion(record.V2rayNVersion);
        if (record.TransactionId == Guid.Empty
            || !CoreFileHash.IsSha256(record.BaselineSha256)
            || !CoreFileHash.IsSha256(record.AppliedSha256))
        {
            throw new CoreSupervisionException("invalid_journal_record", "The core binary recovery journal record is invalid.");
        }
    }

    private static async Task RollBackAppliedCoreAsync(
        CoreBinarySwapPlan plan,
        ValidatedPlan validated,
        PersistCoreSwapJournalCallback persistJournal)
    {
        var currentHash = File.Exists(validated.CorePath)
            ? await CoreFileHash.Sha256Async(validated.CorePath).ConfigureAwait(false)
            : null;
        var backupHash = File.Exists(validated.BackupPath)
            ? await CoreFileHash.Sha256Async(validated.BackupPath).ConfigureAwait(false)
            : null;

        if (currentHash is null
            || backupHash is null
            || !CoreFileHash.Equals(currentHash, plan.AppliedSha256)
            || !CoreFileHash.Equals(backupHash, plan.BaselineSha256))
        {
            throw new CoreBinarySwapConflictException("The failed swap journal update could not be rolled back without overwriting an external modification.");
        }

        File.Replace(validated.BackupPath, validated.CorePath, destinationBackupFileName: null, ignoreMetadataErrors: false);
        var restoredHash = await CoreFileHash.Sha256Async(validated.CorePath).ConfigureAwait(false);
        if (!CoreFileHash.Equals(restoredHash, plan.BaselineSha256))
        {
            throw new CoreBinarySwapConflictException("The emergency core rollback did not restore the baseline hash.");
        }

        var rolledBack = CreateRecord(plan, validated, CoreBinarySwapStage.RolledBack, restoredHash);
        try
        {
            await persistJournal(rolledBack, CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            // The original durable Prepared record remains sufficient for startup recovery.
        }
    }

    private static string ValidateRegularFile(string path, string extension)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var fullPath = Path.GetFullPath(path);
        var root = Path.GetPathRoot(fullPath) ?? string.Empty;
        if (!Path.IsPathFullyQualified(fullPath)
            || fullPath.AsSpan(root.Length).Contains(':')
            || !string.Equals(Path.GetExtension(fullPath), extension, StringComparison.OrdinalIgnoreCase)
            || !File.Exists(fullPath)
            || File.GetAttributes(fullPath).HasFlag(FileAttributes.ReparsePoint))
        {
            throw new CoreSupervisionException("invalid_regular_file", "A core binary swap path is not a regular local file.");
        }

        return fullPath;
    }

    private static bool PathEquals(string first, string second)
    {
        return string.Equals(Path.GetFullPath(first), Path.GetFullPath(second), StringComparison.OrdinalIgnoreCase);
    }

    private static void TryDeleteOwnedStage(string stagePath)
    {
        try
        {
            if (File.Exists(stagePath))
            {
                File.Delete(stagePath);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private sealed record ValidatedPlan(string CorePath, string ShimSourcePath, string BackupPath);
}
