using DuskFlowFence.Recovery;
using DuskFlowFence.Service.Coordination;

namespace DuskFlowFence.Service.Runtime;

internal static class EmergencyProtectedCorePathSet
{
    public static string[] Create(
        RuntimeObservation observation,
        CoreBinarySwapRecoveryState? coreSwap)
    {
        ArgumentNullException.ThrowIfNull(observation);
        var paths = V2rayNProtectedCorePathSet.Create(observation).ToList();

        AddJournalPaths(paths, coreSwap);

        return Complete(paths);
    }

    public static string[] CreateFromJournal(
        CoreBinarySwapRecoveryState? coreSwap,
        string? knownCoreShimPath = null)
    {
        var paths = new List<string>();
        AddJournalPaths(paths, coreSwap);
        if (knownCoreShimPath is not null)
        {
            V2rayNProtectedCorePathSet.AddRequiredPath(
                paths,
                knownCoreShimPath,
                "installed CoreShim");
        }

        return Complete(paths);
    }

    private static void AddJournalPaths(
        List<string> paths,
        CoreBinarySwapRecoveryState? coreSwap)
    {
        if (coreSwap is null)
        {
            return;
        }

        V2rayNProtectedCorePathSet.AddRequiredPath(
            paths,
            coreSwap.CorePath,
            "journal core/shim");
        V2rayNProtectedCorePathSet.AddRequiredPath(
            paths,
            coreSwap.BackupPath,
            "journal real-core backup");
    }

    private static string[] Complete(List<string> paths)
    {
        var protectedPaths = paths
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        if (protectedPaths.Length == 0)
        {
            throw new ProtectionCoordinatorException(
                "runtime.protected-core-unidentified",
                "Every possible protected core path must be identified before installing an emergency guard.");
        }

        return protectedPaths;
    }

}
