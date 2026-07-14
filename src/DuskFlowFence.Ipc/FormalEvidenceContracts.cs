using System.Collections.Immutable;
using DuskFlowFence.Domain;

namespace DuskFlowFence.Ipc;

public static class FormalEvidenceProtocol
{
    public const int CurrentSchemaVersion = 1;

    public const int MaximumRequestBytes = 64 * 1024;

    public const int MaximumDocumentBytes = 4 * 1024 * 1024;

    public const int MaximumRetainedEvents = 512;

    public const int MaximumRetainedCommandCursors = 64;
}

public enum FormalEvidenceEventKind
{
    ServiceStarted,
    CaptureStarted,
    CaptureStopped,
    PolicySnapshot,
    LeakSelfTest,
    RecoveryTrigger,
    RecoveryCompleted,
    CommandAccepted,
    IpcCommandAccepted,
}

public enum FormalEvidenceCommandKind
{
    Begin,
    Probe,
    End,
}

public enum FormalRecoveryTriggerKind
{
    ExplicitExit,
    LeaseExpired,
    ServiceStopping,
}

public enum FormalProbeOutcome
{
    AllowedMobile,
    AllowedCampus,
    BlockedByActivePolicy,
    AttemptedUnderBlockingPolicy,
    Failed,
}

public enum FormalEvidenceCommandAcceptance
{
    Accepted,
    Duplicate,
    RejectedGap,
    RejectedConflict,
    RejectedState,
    EvidenceFailure,
}

public sealed record FormalEvidenceCaptureRequest
{
    public int SchemaVersion { get; init; } = FormalEvidenceProtocol.CurrentSchemaVersion;

    public required Guid CaptureRunId { get; init; }

    public required string Scenario { get; init; }

    public required string CandidatePayloadInventorySha256 { get; init; }

    public required long CommandSequence { get; init; }

    public required FormalEvidenceCommandKind Command { get; init; }

    public required string Phase { get; init; }

    public required DateTimeOffset CreatedAt { get; init; }

    public required DateTimeOffset ExpiresAt { get; init; }

    public ImmutableArray<string> ProxyTargets { get; init; } = [];

    public ImmutableArray<string> DohTargets { get; init; } = [];

    public ImmutableArray<string> Ipv6Targets { get; init; } = [];

    public ImmutableArray<string> DirectTargets { get; init; } = [];

    public ImmutableArray<string> CampusDnsTargets { get; init; } = [];

    public required string CampusInternalQueryName { get; init; }

    public required string ExternalQueryName { get; init; }

    public required string CampusBeaconUri { get; init; }
}

/// <summary>
/// One immutable read of the protected formal-evidence mailbox. Keeping the
/// validated request and the hash of those exact bytes together prevents a
/// mailbox replacement from pairing one request with another request's hash.
/// </summary>
public sealed record FormalEvidenceRequestEnvelope(
    FormalEvidenceCaptureRequest Request,
    string RequestSha256);

public sealed record FormalEvidenceCommandReceipt
{
    public required Guid CaptureRunId { get; init; }

    public required string Scenario { get; init; }

    public required string CandidatePayloadInventorySha256 { get; init; }

    public required long CommandSequence { get; init; }

    public required FormalEvidenceCommandKind Command { get; init; }

    public required string Phase { get; init; }

    public required string RequestSha256 { get; init; }

    public required DateTimeOffset AcceptedAt { get; init; }
}

/// <summary>
/// A durable cursor independent of the bounded event collection. It is the
/// replay barrier used when the Windows service restarts during one capture.
/// </summary>
public sealed record FormalEvidenceCommandCursor
{
    public required Guid CaptureRunId { get; init; }

    public required string Scenario { get; init; }

    public required string CandidatePayloadInventorySha256 { get; init; }

    public required long LastAcceptedSequence { get; init; }

    public required string LastRequestSha256 { get; init; }

    public required FormalEvidenceCommandKind LastCommand { get; init; }

    public required string LastPhase { get; init; }

    public required bool CaptureStarted { get; init; }

    public required bool CaptureStopped { get; init; }

    public required DateTimeOffset UpdatedAt { get; init; }
}

public sealed record FormalInterfaceEvidence
{
    public required Guid InterfaceGuid { get; init; }

    public required ulong InterfaceLuid { get; init; }

    public required int Ipv4IfIndex { get; init; }

    public required int Ipv6IfIndex { get; init; }

    public required string FriendlyName { get; init; }

    public required string MediaType { get; init; }

    public string? Ssid { get; init; }

    public required string Role { get; init; }

    public bool SelectedCampus { get; init; }

    public bool SelectedMobile { get; init; }

    public required string CampusProbeHealth { get; init; }

    public required string PublicHealth { get; init; }

    public ImmutableArray<string> SourceAddresses { get; init; } = [];
}

public sealed record FormalPolicyEvidence
{
    public required long Generation { get; init; }

    public required DateTimeOffset ObservedAt { get; init; }

    public required ProtectionState FromState { get; init; }

    public required ProtectionState State { get; init; }

    public OutageId? ActiveOutageId { get; init; }

    public OutageId? CampusOverrideOutageId { get; init; }

    public DateTimeOffset? CampusOverrideGrantedAt { get; init; }

    public bool CampusOverrideRiskConfirmed { get; init; }

    public bool PromptRequired { get; init; }

    public required string RoleSignature { get; init; }

    public required string ExternalDnsAction { get; init; }

    public required string Ipv6Action { get; init; }

    public required string CampusBeaconUri { get; init; }

    public ImmutableArray<FormalInterfaceEvidence> Interfaces { get; init; } = [];
}

public sealed record FormalProcessEvidence
{
    public required int ProcessId { get; init; }

    public required string ImagePath { get; init; }

    /// <summary>
    /// SHA-256 of the exact executable image observed for this process.
    /// Process identity is intentionally not accepted from PID/path alone.
    /// </summary>
    public required string ImageSha256 { get; init; }

    public required DateTimeOffset StartedAt { get; init; }
}

public sealed record FormalSocketEvidence
{
    public required string Transport { get; init; }

    public required string LocalAddress { get; init; }

    public required int LocalPort { get; init; }

    public required string RemoteAddress { get; init; }

    public required int RemotePort { get; init; }
}

public sealed record FormalProbeEvidence
{
    public required LeakSelfTestCheckKind Kind { get; init; }

    public required string Classification { get; init; }

    public required FormalProbeOutcome Outcome { get; init; }

    /// <summary>
    /// True only when the active probe was actually issued to the managed
    /// component. This prevents a missing local listener or broken node from
    /// being misclassified as successful leak blocking.
    /// </summary>
    public required bool RequestIssued { get; init; }

    public required DateTimeOffset StartedAt { get; init; }

    public required DateTimeOffset CompletedAt { get; init; }

    public required string LogicalTarget { get; init; }

    public string? QueryName { get; init; }

    public string? LocalSourceAddress { get; init; }

    public FormalProcessEvidence? Process { get; init; }

    public ImmutableArray<FormalSocketEvidence> OuterSockets { get; init; } = [];

    public ImmutableArray<ulong> MatchingWfpFilterIds { get; init; } = [];

    public required string ReasonCode { get; init; }
}

public sealed record FormalLeakSelfTestEvidence
{
    public required Guid CaptureRunId { get; init; }

    public required string Scenario { get; init; }

    public required string Phase { get; init; }

    public required string CandidatePayloadInventorySha256 { get; init; }

    public required string RequestSha256 { get; init; }

    public required FormalEvidenceCommandReceipt Command { get; init; }

    public required string JournalTransactionId { get; init; }

    public required string WfpSessionKey { get; init; }

    public required long WfpGeneration { get; init; }

    public required FormalProcessEvidence Core { get; init; }

    public required FormalPolicyEvidence Policy { get; init; }

    public ImmutableArray<FormalProbeEvidence> Probes { get; init; } = [];
}

public sealed record FormalRecoveryEvidence
{
    public required FormalRecoveryTriggerKind Trigger { get; init; }

    public required Guid ClientLeaseId { get; init; }

    public required int ClientProcessId { get; init; }

    public required int ClientWindowsSessionId { get; init; }

    public required DateTimeOffset ClientLeaseAcquiredAt { get; init; }

    public required bool Completed { get; init; }
}

public sealed record FormalAcceptedIpcCommandEvidence
{
    public required Guid RequestId { get; init; }

    public required DateTimeOffset OccurredAt { get; init; }

    public required Guid ClientLeaseId { get; init; }

    public required int ClientProcessId { get; init; }

    public required int ClientWindowsSessionId { get; init; }

    public required ClientCommandKind Kind { get; init; }

    public OutageId? OutageId { get; init; }

    public Guid? RiskChallengeId { get; init; }

    public required bool RiskConfirmed { get; init; }

    public required CommandResultCode ResultCode { get; init; }

    public required string ReasonCode { get; init; }

    public required long StatusSequence { get; init; }

    public required long Generation { get; init; }
}

public sealed record FormalEvidenceEvent
{
    public required long Sequence { get; init; }

    public required Guid EventId { get; init; }

    public required FormalEvidenceEventKind Kind { get; init; }

    public required DateTimeOffset OccurredAt { get; init; }

    public Guid? CaptureRunId { get; init; }

    public required int ServiceProcessId { get; init; }

    public required DateTimeOffset ServiceStartedAt { get; init; }

    public FormalPolicyEvidence? Policy { get; init; }

    public FormalLeakSelfTestEvidence? LeakSelfTest { get; init; }

    public FormalRecoveryEvidence? Recovery { get; init; }

    public FormalEvidenceCommandReceipt? Command { get; init; }

    public FormalAcceptedIpcCommandEvidence? AcceptedIpcCommand { get; init; }
}

public sealed record FormalEvidenceDocument
{
    public int SchemaVersion { get; init; } = FormalEvidenceProtocol.CurrentSchemaVersion;

    public required long Revision { get; init; }

    public required DateTimeOffset UpdatedAt { get; init; }

    public ImmutableArray<FormalEvidenceEvent> Events { get; init; } = [];

    public ImmutableArray<FormalEvidenceCommandCursor> CommandCursors { get; init; } = [];
}
