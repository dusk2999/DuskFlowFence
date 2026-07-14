using System.Collections.Immutable;
using System.Security.Cryptography;

namespace DuskFlowFence.Recovery;

public enum RecoveryStage
{
    BaselineCaptured = 0,
    ArmingGuardInstalled = 1,
    HelpersStarted = 2,
    RuntimeConfigurationPatched = 3,
    DnsApplied = 4,
    Active = 5,
    Recovering = 6,
    Restored = 7,
    Conflict = 8,
}

public enum RecoveryEventKind
{
    StageChanged,
    ManagedArtifactCreated,
    ChildProcessStarted,
    ExternalDriftDetected,
    RestoreActionCompleted,
    RestoreConflictDetected,
}

public sealed record DnsBaselineEntry(
    Guid InterfaceGuid,
    bool IsAutomatic,
    ImmutableArray<string> NameServers,
    ImmutableArray<string> SearchList,
    bool RegisterThisConnectionsAddresses,
    bool UseSuffixWhenRegistering);

public sealed record RouteBaselineEntry(
    ulong InterfaceLuid,
    string Destination,
    int PrefixLength,
    string NextHop,
    uint Metric,
    uint Protocol);

public sealed record V2rayNRuntimeBaseline(
    string ExecutablePath,
    string FileVersion,
    string CoreType,
    string GeneratedConfigurationPath,
    string GeneratedConfigurationSha256)
{
    public bool GeneratedConfigurationCaptured { get; init; } = true;
}

public sealed record ProtectionBaseline(
    ImmutableArray<DnsBaselineEntry> Dns,
    ImmutableArray<RouteBaselineEntry> Routes,
    V2rayNRuntimeBaseline V2rayN);

public sealed record ManagedArtifact(
    string Path,
    string Sha256,
    string Purpose);

public sealed record CoreBinarySwapRecoveryState(
    Guid TransactionId,
    string CoreKind,
    string V2rayNVersion,
    string CorePath,
    string BackupPath,
    string BaselineSha256,
    string AppliedSha256,
    string Stage,
    DateTimeOffset WrittenAtUtc,
    string? CurrentSha256);

public enum CoreShimSessionFileRecoveryStage
{
    Prepared,
    Applied,
}

public sealed record CoreShimSessionFileRecoveryState(
    string Path,
    string? AppliedSha256,
    long Generation)
{
    // Null denotes the schema-v1 legacy Applied form. Keeping this additive
    // representation allows unfinished journals written by earlier builds to
    // remain recoverable.
    public CoreShimSessionFileRecoveryStage? Stage { get; init; }

    public string? ExpectedSha256 { get; init; }

    public string? RecoverySha256 => Stage switch
    {
        CoreShimSessionFileRecoveryStage.Prepared => ExpectedSha256,
        CoreShimSessionFileRecoveryStage.Applied => AppliedSha256,
        null => AppliedSha256,
        _ => null,
    };
}

public sealed record ManagedChildProcessRecoveryState(
    int ProcessId,
    string Kind,
    string ExecutablePath,
    string ExecutableSha256,
    DateTimeOffset StartedAtUtc);

public sealed record AppliedProtectionState(
    ImmutableArray<ManagedArtifact> ManagedArtifacts,
    ImmutableArray<int> ChildProcessIds,
    Guid? WfpSessionKey,
    bool RequiresV2rayNRegeneration)
{
    public static AppliedProtectionState Empty { get; } = new(
        [],
        [],
        null,
        false);

    public CoreBinarySwapRecoveryState? CoreBinarySwap { get; init; }

    public CoreShimSessionFileRecoveryState? CoreShimSessionFile { get; init; }

    public ImmutableArray<ulong> WfpFilterIds { get; init; } = [];

    public ImmutableArray<ManagedChildProcessRecoveryState> ManagedChildProcesses
    { get; init; } = [];
}

public sealed record RecoveryJournalEvent(
    ulong Sequence,
    RecoveryEventKind Kind,
    RecoveryStage Stage,
    DateTimeOffset RecordedAt,
    string Code);

public sealed record RecoveryJournal
{
    public const int CurrentSchemaVersion = 1;

    public required int SchemaVersion { get; init; }

    public required Guid TransactionId { get; init; }

    public required string SessionNonce { get; init; }

    public required ulong Revision { get; init; }

    public required RecoveryStage Stage { get; init; }

    public required DateTimeOffset CreatedAt { get; init; }

    public required DateTimeOffset UpdatedAt { get; init; }

    public required ProtectionBaseline Baseline { get; init; }

    public AppliedProtectionState Applied { get; init; } = AppliedProtectionState.Empty;

    public ImmutableArray<RecoveryJournalEvent> Events { get; init; } = [];

    public static RecoveryJournal Create(ProtectionBaseline baseline)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        var timestamp = DateTimeOffset.UtcNow;
        var transactionId = Guid.NewGuid();
        return new RecoveryJournal
        {
            SchemaVersion = CurrentSchemaVersion,
            TransactionId = transactionId,
            SessionNonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
            Revision = 0,
            Stage = RecoveryStage.BaselineCaptured,
            CreatedAt = timestamp,
            UpdatedAt = timestamp,
            Baseline = baseline,
            Events =
            [
                new RecoveryJournalEvent(
                    0,
                    RecoveryEventKind.StageChanged,
                    RecoveryStage.BaselineCaptured,
                    timestamp,
                    "baseline-captured"),
            ],
        };
    }
}
