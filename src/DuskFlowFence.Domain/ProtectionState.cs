namespace DuskFlowFence.Domain;

public enum ProtectionState
{
    Idle,
    Observing,
    Arming,
    Protected,
    CampusPublicDegraded,
    MobileLostBlocked,
    CampusOverride,
    NodeFaultBlocked,
    ConflictBlocked,
    Recovering,
}
