using DuskFlowFence.V2rayN.Abstractions.Supervision;
using DuskFlowFence.V2rayN.V7.Supervision;

namespace DuskFlowFence.Maintenance;

internal sealed class WindowsCoreSwapRestorer : ICoreSwapRestorer
{
    public async ValueTask<ComponentRecoveryResult> RestoreAsync(
        CoreSwapRecoveryRecord? record,
        Func<CoreSwapRecoveryRecord, CancellationToken, ValueTask> persist,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(persist);
        if (record is null)
        {
            return ComponentRecoveryResult.Clean;
        }

        if (!Enum.TryParse<SupervisedCoreKind>(
                record.CoreKind,
                ignoreCase: false,
                out var kind)
            || !Enum.TryParse<CoreBinarySwapStage>(
                record.Stage,
                ignoreCase: false,
                out var stage))
        {
            return Conflict("core.record-invalid", "核心替换恢复记录无效。", record.CorePath);
        }

        if (!IsSafeCoreRecord(record, kind))
        {
            return Conflict(
                "core.path-not-owned",
                "核心替换路径不符合受支持核心名称、同目录备份或常规文件约束，已保留。",
                record.CorePath);
        }

        var journal = new CoreBinarySwapJournalRecord(
            record.TransactionId,
            kind,
            record.V2rayNVersion,
            record.CorePath,
            record.BackupPath,
            record.BaselineSha256,
            record.AppliedSha256,
            stage,
            record.WrittenAtUtc,
            record.CurrentSha256);
        try
        {
            var result = await CoreBinarySwapTransaction.RestoreAsync(
                journal,
                async (updated, token) =>
                {
                    await persist(
                        new CoreSwapRecoveryRecord(
                            updated.TransactionId,
                            updated.CoreKind.ToString(),
                            updated.V2rayNVersion,
                            updated.CorePath,
                            updated.BackupPath,
                            updated.BaselineSha256,
                            updated.AppliedSha256,
                            updated.Stage.ToString(),
                            updated.WrittenAtUtc,
                            updated.CurrentSha256),
                        token).ConfigureAwait(false);
                    return new CoreSwapJournalReceipt(
                        updated.TransactionId,
                        updated.Stage,
                        updated.BaselineSha256,
                        updated.AppliedSha256,
                        DurablyPersisted: true);
                },
                cancellationToken).ConfigureAwait(false);
            return result.Status switch
            {
                CoreBinaryRestoreStatus.Restored => Information(
                    "core.restored",
                    "已按 baseline/applied/current 三向校验恢复核心文件。",
                    record.CorePath),
                CoreBinaryRestoreStatus.AlreadyBaseline => Information(
                    "core.already-baseline",
                    "核心文件已经是记录的 baseline。",
                    record.CorePath),
                CoreBinaryRestoreStatus.ExternalModificationConflict => Conflict(
                    "core.external-modification",
                    "核心文件已被外部修改，已保留。",
                    record.CorePath),
                CoreBinaryRestoreStatus.MissingBackupConflict => Conflict(
                    "core.backup-conflict",
                    "核心备份缺失或哈希不匹配，已保留当前文件。",
                    record.BackupPath),
                _ => throw new InvalidOperationException(
                    "核心恢复返回了未知状态。"),
            };
        }
        catch (CoreBinarySwapConflictException exception)
        {
            return Conflict(
                "core.restore-conflict",
                exception.Message,
                record.CorePath);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            return new ComponentRecoveryResult(
            [
                new MaintenanceFinding(
                    "core.restore-failed",
                    MaintenanceFindingSeverity.Failure,
                    exception.Message,
                    record.CorePath),
            ]);
        }
    }

    private static ComponentRecoveryResult Information(
        string code,
        string message,
        string path)
    {
        return new ComponentRecoveryResult(
        [
            new MaintenanceFinding(
                code,
                MaintenanceFindingSeverity.Information,
                message,
                path),
        ]);
    }

    private static ComponentRecoveryResult Conflict(
        string code,
        string message,
        string path)
    {
        return new ComponentRecoveryResult(
        [
            new MaintenanceFinding(
                code,
                MaintenanceFindingSeverity.Conflict,
                message,
                path),
        ]);
    }

    private static bool IsSafeCoreRecord(
        CoreSwapRecoveryRecord record,
        SupervisedCoreKind kind)
    {
        if (!Path.IsPathFullyQualified(record.CorePath)
            || !Path.IsPathFullyQualified(record.BackupPath))
        {
            return false;
        }

        var corePath = Path.GetFullPath(record.CorePath);
        var backupPath = Path.GetFullPath(record.BackupPath);
        var coreRoot = Path.GetPathRoot(corePath) ?? string.Empty;
        var backupRoot = Path.GetPathRoot(backupPath) ?? string.Empty;
        if (corePath.AsSpan(coreRoot.Length).Contains(':')
            || backupPath.AsSpan(backupRoot.Length).Contains(':')
            || string.Equals(corePath, backupPath, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(
                Path.GetDirectoryName(corePath),
                Path.GetDirectoryName(backupPath),
                StringComparison.OrdinalIgnoreCase)
            || !string.Equals(
                Path.GetExtension(backupPath),
                ".exe",
                StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var validCoreName = kind switch
        {
            SupervisedCoreKind.Xray => string.Equals(
                Path.GetFileName(corePath),
                "xray.exe",
                StringComparison.OrdinalIgnoreCase),
            SupervisedCoreKind.SingBox => Path.GetFileName(corePath) is var fileName
                && (string.Equals(
                        fileName,
                        "sing-box.exe",
                        StringComparison.OrdinalIgnoreCase)
                    || string.Equals(
                        fileName,
                        "sing-box-client.exe",
                        StringComparison.OrdinalIgnoreCase)),
            _ => false,
        };
        return validCoreName
            && !IsReparsePointIfPresent(corePath)
            && !IsReparsePointIfPresent(backupPath);
    }

    private static bool IsReparsePointIfPresent(string path)
    {
        return File.Exists(path)
            && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
    }
}
