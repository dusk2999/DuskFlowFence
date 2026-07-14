using System.Collections.Immutable;
using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;

namespace DuskFlowFence.Ipc;

public static class IpcProtocol
{
    public const int CurrentVersion = 1;
    public const int MaximumMessageBytes = 256 * 1024;
    public const string PipeName = "DuskFlowFence.Service.v1";
    public const string ServiceName = "DuskFlowFence";
}

public enum ClientCommandKind
{
    GetStatus,
    StartProtection,
    Heartbeat,
    RequestCampusOverrideRiskChallenge,
    AuthorizeCampusForCurrentOutage,
    ContinueBlocking,
    ReopenBlockedStatePrompt,
    RevokeCampusOverride,
    OpenNetworkSettingsAcknowledged,
    RefreshObservation,
    ValidateSettings,
    SaveSettings,
    RunLeakSelfTest,
    ExitAndRestore,
}

public enum ServiceMessageKind
{
    CommandResult,
    StatusUpdated,
    PromptRequired,
    LeaseExpiring,
    RecoveryProgress,
    ProtocolError,
}

public enum CommandResultCode
{
    Accepted,
    Rejected,
    StaleOutage,
    InvalidLease,
    Conflict,
    RecoveryInProgress,
    ProtocolMismatch,
}

public sealed record ClientHello(
    int MinimumProtocolVersion,
    int MaximumProtocolVersion,
    string AppVersion,
    int ProcessId,
    int WindowsSessionId,
    string UserSid,
    string ClientChallenge)
{
    public override string ToString()
    {
        return $"ClientHello {{ MinimumProtocolVersion = {MinimumProtocolVersion}, MaximumProtocolVersion = {MaximumProtocolVersion}, AppVersion = {AppVersion}, ProcessId = {ProcessId}, WindowsSessionId = {WindowsSessionId}, UserSid = [REDACTED], ClientChallenge = [REDACTED] }}";
    }
}

public sealed record ServiceHello
{
    public required int ProtocolVersion { get; init; }

    public required string ServiceVersion { get; init; }

    public required Guid LeaseId { get; init; }

    public required string StatusSigningKey { get; init; }

    public required string SessionNonce { get; init; }

    public required string ClientChallenge { get; init; }

    public required bool AppIdentityVerified { get; init; }

    public required string AppIdentityReasonCode { get; init; }

    public required TimeSpan HeartbeatInterval { get; init; }

    public required TimeSpan LeaseTimeout { get; init; }

    public override string ToString()
    {
        return $"ServiceHello {{ ProtocolVersion = {ProtocolVersion}, ServiceVersion = {ServiceVersion}, LeaseId = {LeaseId}, StatusSigningKey = [REDACTED], SessionNonce = [REDACTED], ClientChallenge = [REDACTED], AppIdentityVerified = {AppIdentityVerified}, AppIdentityReasonCode = {AppIdentityReasonCode}, HeartbeatInterval = {HeartbeatInterval}, LeaseTimeout = {LeaseTimeout} }}";
    }
}

public sealed record ClientCommand(
    Guid RequestId,
    Guid LeaseId,
    long CommandSequence,
    long ExpectedStatusSequence,
    string SessionNonce,
    ClientCommandKind Kind,
    OutageId? OutageId,
    bool RiskConfirmed,
    DateTimeOffset SentAt)
{
    public long? ExpectedSettingsRevision { get; init; }

    public DuskFlowFenceSettings? Settings { get; init; }

    public Guid? RiskChallengeId { get; init; }

    public override string ToString()
    {
        return $"ClientCommand {{ RequestId = {RequestId}, LeaseId = {LeaseId}, CommandSequence = {CommandSequence}, ExpectedStatusSequence = {ExpectedStatusSequence}, SessionNonce = [REDACTED], Kind = {Kind}, OutageId = {OutageId}, RiskChallengeId = {RiskChallengeId}, RiskConfirmed = {RiskConfirmed}, SentAt = {SentAt}, ExpectedSettingsRevision = {ExpectedSettingsRevision}, Settings = [REDACTED] }}";
    }
}

public sealed record CommandResult(
    Guid RequestId,
    CommandResultCode Code,
    string ReasonCode,
    long StatusSequence)
{
    public Guid? RiskChallengeId { get; init; }

    public DateTimeOffset? RiskChallengeExpiresAt { get; init; }
}

public sealed record ServiceMessage(
    Guid MessageId,
    ServiceMessageKind Kind,
    Guid? CorrelationId,
    CommandResult? CommandResult,
    SignedStatusSnapshot? Status,
    DateTimeOffset SentAt);

public sealed record InterfaceStatus(
    NetworkInterfaceId Id,
    string FriendlyName,
    InterfaceRole Role,
    HealthStatus LinkHealth,
    HealthStatus CampusPresence,
    HealthStatus PublicHealth,
    bool IsSelected,
    bool IsRemembered)
{
    /// <summary>
    /// Stable HMAC-derived identifier used to match a previously confirmed
    /// network without exposing raw adapter or access-point identifiers.
    /// </summary>
    public string? FingerprintId { get; init; }

    /// <summary>
    /// Indicates that the current evidence is sufficient for the user to
    /// confirm and remember this interface's role.
    /// </summary>
    public bool CanConfirmRole { get; init; }
}

public enum LeakSelfTestState
{
    NotRun,
    Running,
    Passed,
    Failed,
    Unavailable,
}

public enum LeakSelfTestCheckKind
{
    DirectIpv4,
    ProxyTcp,
    ProxyUdp,
    ExternalDns,
    Ipv6,
    Recovery,
}

public sealed record LeakSelfTestCheck(
    LeakSelfTestCheckKind Kind,
    LeakSelfTestState State,
    string ReasonCode);

public sealed record LeakSelfTestStatus(
    Guid? RunId,
    LeakSelfTestState State,
    DateTimeOffset? StartedAt,
    DateTimeOffset? CompletedAt,
    ImmutableArray<LeakSelfTestCheck> Checks)
{
    public FormalLeakSelfTestEvidence? FormalEvidence { get; init; }

    public static LeakSelfTestStatus NotRun { get; } = new(
        RunId: null,
        LeakSelfTestState.NotRun,
        StartedAt: null,
        CompletedAt: null,
        Checks: []);
}

public sealed record StatusSnapshot
{
    public required Guid ServiceInstanceId { get; init; }

    public required Guid LeaseId { get; init; }

    public required long Sequence { get; init; }

    public required long Generation { get; init; }

    public required DateTimeOffset CreatedAt { get; init; }

    public required ProtectionState State { get; init; }

    public required PolicyReasonCode PrimaryReason { get; init; }

    public ImmutableArray<PolicyReasonCode> Reasons { get; init; } = [];

    public ImmutableArray<InterfaceStatus> Interfaces { get; init; } = [];

    public required V2rayNRuntimeStatus V2rayNStatus { get; init; }

    public string? V2rayNPath { get; init; }

    public string? V2rayNVersion { get; init; }

    public string? V2rayNCoreKind { get; init; }

    public bool? TunEnabled { get; init; }

    public string? ActiveNodeDisplayId { get; init; }

    public HealthStatus CampusInternalHealth { get; init; } = HealthStatus.Unknown;

    public HealthStatus CampusPublicHealth { get; init; } = HealthStatus.Unknown;

    public HealthStatus MobilePublicHealth { get; init; } = HealthStatus.Unknown;

    public required ProxyNodeHealth NodeHealth { get; init; }

    public required string DnsMode { get; init; }

    public required string Ipv6Egress { get; init; }

    public OutageId? ActiveOutageId { get; init; }

    public bool PromptRequired { get; init; }

    public bool CanOfferCampusOverride { get; init; }

    public bool IsHighRisk { get; init; }

    public bool RecoveryRequired { get; init; }

    public string? ConflictCode { get; init; }

    public long SettingsRevision { get; init; }

    public bool FirstRunCompleted { get; init; }

    public ImmutableArray<string> SettingsValidationCodes { get; init; } = [];

    public LeakSelfTestStatus LeakSelfTest { get; init; } =
        LeakSelfTestStatus.NotRun;
}

public sealed record SignedStatusSnapshot(
    StatusSnapshot Payload,
    string Signature)
{
    public override string ToString()
    {
        return $"SignedStatusSnapshot {{ Sequence = {Payload.Sequence}, Generation = {Payload.Generation}, State = {Payload.State}, Signature = [REDACTED] }}";
    }
}
