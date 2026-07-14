namespace DuskFlowFence.Recovery;

public enum ThreeWayRestoreAction
{
    NoAction,
    RestoreBaseline,
    PreserveCurrentAndReportConflict,
}

public sealed record ThreeWayRestoreDecision<T>(
    ThreeWayRestoreAction Action,
    T Baseline,
    T Applied,
    T Current);

public static class ThreeWayRestore
{
    public static ThreeWayRestoreDecision<T> Decide<T>(
        T baseline,
        T applied,
        T current,
        IEqualityComparer<T>? comparer = null)
    {
        comparer ??= EqualityComparer<T>.Default;
        var currentIsBaseline = comparer.Equals(current, baseline);
        var currentIsApplied = comparer.Equals(current, applied);
        var action = currentIsBaseline
            ? ThreeWayRestoreAction.NoAction
            : currentIsApplied
                ? ThreeWayRestoreAction.RestoreBaseline
                : ThreeWayRestoreAction.PreserveCurrentAndReportConflict;

        return new ThreeWayRestoreDecision<T>(action, baseline, applied, current);
    }
}
