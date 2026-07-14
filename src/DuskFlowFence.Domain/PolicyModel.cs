using System.Collections.Immutable;

namespace DuskFlowFence.Domain;

public enum PolicyReasonCode
{
    NoActiveProtectionSession,
    CampusNotDetected,
    WaitingForV2rayN,
    WaitingForTun,
    ArmingRequired,
    SafetyComponentsNotVerified,
    ProtectedWithDualEgress,
    CampusPublicUnavailable,
    MobileUnavailable,
    MobileInterfaceChanged,
    MobileRecovered,
    CampusOverrideGranted,
    CampusOverrideActive,
    CampusOverrideRevoked,
    StaleOutageCommand,
    NodeUnhealthy,
    NodeHealthUnknown,
    UnknownInterface,
    ConflictingTunOrVpn,
    UnsupportedV2rayNVersion,
    UnsupportedV2rayNTopology,
    UnknownV2rayNState,
    ExplicitConflict,
    RecoveryRequired,
    RecoveryInProgress,
    RecoveryFailed,
    PromptRequired,
    PromptSuppressedByCooldown,
    PromptAlreadyHandled,
}

public enum TrafficClass
{
    CampusInternalIpv4,
    CampusInternalDns,
    DirectPublicIpv4,
    ProxyAndNode,
    ExternalDns,
    Ipv6,
}

public enum TrafficAction
{
    Baseline,
    UseCampus,
    UseCampusInternalDns,
    UseSelectedMobile,
    UseMobileDoh,
    UseCampusDoh,
    Block,
    ReturnServFail,
    NotApplicable,
}

public sealed record TrafficDecision(
    TrafficClass TrafficClass,
    TrafficAction Action,
    NetworkInterfaceId? InterfaceId,
    PolicyReasonCode Reason);

public sealed record TrafficPolicy(
    TrafficDecision CampusInternalIpv4,
    TrafficDecision CampusInternalDns,
    TrafficDecision DirectPublicIpv4,
    TrafficDecision ProxyAndNode,
    TrafficDecision ExternalDns,
    TrafficDecision Ipv6)
{
    public ImmutableArray<TrafficDecision> All =>
    [
        CampusInternalIpv4,
        CampusInternalDns,
        DirectPublicIpv4,
        ProxyAndNode,
        ExternalDns,
        Ipv6,
    ];
}

public enum PolicyActionPhase
{
    Tighten = 10,
    TerminateDisallowedConnections = 20,
    Configure = 30,
    Verify = 40,
    Relax = 50,
    Restore = 60,
    RemoveGuards = 70,
    Notify = 90,
}

public enum PolicyActionKind
{
    KeepBaseline,
    TightenSensitiveTraffic,
    TerminateDisallowedManagedConnections,
    ConfigureTrafficMatrix,
    ConfigureDirectRelay,
    ConfigureDnsBroker,
    ConfigureV2rayN,
    VerifyBoundEgress,
    RelaxVerifiedPaths,
    RelaxCampusOverridePaths,
    BeginRecovery,
    RestoreBaseline,
    RemoveSessionGuards,
    RevokeCampusOverride,
    ShowMobileOutagePrompt,
    ShowUnknownInterfacePrompt,
    PublishStatus,
}

public sealed record PolicyAction(
    int Sequence,
    PolicyActionPhase Phase,
    PolicyActionKind Kind,
    PolicyReasonCode Reason);

public sealed record ProtectionStateTransition(
    ProtectionState From,
    ProtectionState To,
    PolicyReasonCode Reason,
    long Generation,
    DateTimeOffset OccurredAt);

public sealed record PolicySnapshot(
    long Generation,
    DateTimeOffset CreatedAt,
    ProtectionState State,
    ProtectionStateTransition Transition,
    PolicyReasonCode PrimaryReason,
    ImmutableArray<PolicyReasonCode> Reasons,
    NetworkClassification Network,
    TrafficPolicy Traffic,
    ImmutableArray<PolicyAction> Actions,
    OutageId? ActiveOutageId,
    CampusOverrideLease? CampusOverride,
    bool PromptRequired,
    bool CanOfferCampusOverride,
    bool IsHighRisk);

public sealed record PolicyEvaluationResult(
    PolicySnapshot Snapshot,
    PolicyContext NextContext);
