namespace DuskFlowFence.Domain;

public readonly record struct OutageId(long Epoch)
{
    public override string ToString() => $"mobile-outage-{Epoch}";
}

public sealed record CampusOverrideLease(
    OutageId OutageId,
    DateTimeOffset GrantedAt);

public sealed record OutagePromptState(
    OutageId OutageId,
    string RoleSignature,
    bool IsHandled,
    bool AutomaticPromptEmitted,
    bool PromptPending);

public sealed record PolicyContext(
    long LastGeneration,
    ProtectionState State,
    long LastOutageEpoch,
    OutageId? ActiveOutageId,
    CampusOverrideLease? CampusOverride,
    OutagePromptState? PromptState,
    DateTimeOffset? LastPromptAt,
    string LastRoleSignature,
    NetworkInterfaceId? LastSelectedMobileInterface,
    string LastRuntimeFingerprint,
    long LastRuntimeReconfigurationEpoch)
{
    public static PolicyContext Initial { get; } = new(
        LastGeneration: 0,
        State: ProtectionState.Idle,
        LastOutageEpoch: 0,
        ActiveOutageId: null,
        CampusOverride: null,
        PromptState: null,
        LastPromptAt: null,
        LastRoleSignature: string.Empty,
        LastSelectedMobileInterface: null,
        LastRuntimeFingerprint: string.Empty,
        LastRuntimeReconfigurationEpoch: 0);
}
