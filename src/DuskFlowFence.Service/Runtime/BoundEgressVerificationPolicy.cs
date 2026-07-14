using DuskFlowFence.Domain;
using DuskFlowFence.Service.Coordination;

namespace DuskFlowFence.Service.Runtime;

internal enum BoundEgressVerificationTarget
{
    StructuralOnly,
    SelectedMobile,
    SelectedCampus,
}

internal static class BoundEgressVerificationPolicy
{
    public static BoundEgressVerificationTarget GetTarget(ProtectionState state) => state switch
    {
        ProtectionState.Arming or
        ProtectionState.Protected or
        ProtectionState.CampusPublicDegraded =>
            BoundEgressVerificationTarget.SelectedMobile,
        ProtectionState.CampusOverride =>
            BoundEgressVerificationTarget.SelectedCampus,
        ProtectionState.MobileLostBlocked or
        ProtectionState.NodeFaultBlocked =>
            BoundEgressVerificationTarget.StructuralOnly,
        _ => throw new ProtectionCoordinatorException(
            "runtime.verification-state-unsupported",
            $"The protection state {state} does not define a bound-egress verification target."),
    };
}
