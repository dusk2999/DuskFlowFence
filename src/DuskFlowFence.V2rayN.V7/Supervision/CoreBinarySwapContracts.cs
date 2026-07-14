using DuskFlowFence.V2rayN.Abstractions.Supervision;

namespace DuskFlowFence.V2rayN.V7.Supervision;

public enum CoreBinarySwapStage
{
    Prepared,
    Installed,
    RestorePrepared,
    Restored,
    RolledBack,
    Conflict,
}

public sealed record ArmingGuardReceipt(long Generation, bool Confirmed, DateTimeOffset ConfirmedAtUtc);

public sealed record CoreBinarySwapPlan(
    Guid TransactionId,
    SupervisedCoreKind CoreKind,
    string ObservedV2rayNFileVersion,
    string CorePath,
    string ShimSourcePath,
    string BackupPath,
    string BaselineSha256,
    string AppliedSha256,
    long GuardGeneration);

public sealed record CoreBinarySwapJournalRecord(
    Guid TransactionId,
    SupervisedCoreKind CoreKind,
    string V2rayNVersion,
    string CorePath,
    string BackupPath,
    string BaselineSha256,
    string AppliedSha256,
    CoreBinarySwapStage Stage,
    DateTimeOffset WrittenAtUtc,
    string? CurrentSha256 = null);

public sealed record CoreSwapJournalReceipt(
    Guid TransactionId,
    CoreBinarySwapStage Stage,
    string BaselineSha256,
    string AppliedSha256,
    bool DurablyPersisted);

public delegate ValueTask<ArmingGuardReceipt> ConfirmArmingGuardCallback(
    long generation,
    CancellationToken cancellationToken);

public delegate ValueTask<CoreSwapJournalReceipt> PersistCoreSwapJournalCallback(
    CoreBinarySwapJournalRecord record,
    CancellationToken cancellationToken);

public sealed record CoreBinarySwapApplyResult(CoreBinarySwapJournalRecord JournalRecord);

public enum CoreBinaryRestoreStatus
{
    Restored,
    AlreadyBaseline,
    ExternalModificationConflict,
    MissingBackupConflict,
}

public sealed record CoreBinaryRestoreResult(CoreBinaryRestoreStatus Status, string? CurrentSha256);

public sealed class CoreBinarySwapConflictException(string message) : IOException(message);
