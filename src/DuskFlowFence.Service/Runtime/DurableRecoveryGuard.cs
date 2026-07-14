using DuskFlowFence.Configuration;
using DuskFlowFence.Network.Abstractions.Wfp;
using DuskFlowFence.Recovery;

namespace DuskFlowFence.Service.Runtime;

internal static class DurableRecoveryGuard
{
    public static WfpCompiledRuleSet Compile(
        WfpPolicyPlanFactory plans,
        long generation,
        DuskFlowFenceSettings settings,
        CoreBinarySwapRecoveryState? coreSwap,
        string? knownCoreShimPath = null)
    {
        ArgumentNullException.ThrowIfNull(plans);
        ArgumentNullException.ThrowIfNull(settings);
        return plans.CompileRecoveryGuard(
            generation,
            settings,
            EmergencyProtectedCorePathSet.CreateFromJournal(
                coreSwap,
                knownCoreShimPath));
    }
}
