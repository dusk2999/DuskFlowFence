namespace DuskFlowFence.Service.Runtime;

internal enum V2rayNCoreSelectionState
{
    Ready,
    Reloading,
    UnsupportedTopology,
}

internal sealed record V2rayNCoreProcessCandidate(
    string Kind,
    string Path,
    int ProcessId,
    int? ParentProcessId,
    string? Sha256);

internal sealed record ExpectedSupervisedCore(
    string Kind,
    string ShimPath,
    string ActualPath,
    string ShimSha256,
    string ActualSha256);

internal sealed record V2rayNCoreProcessSelection(
    V2rayNCoreSelectionState State,
    V2rayNCoreProcessCandidate? Core);

internal static class V2rayNCoreProcessSelector
{
    public static V2rayNCoreProcessSelection Select(
        IReadOnlyList<V2rayNCoreProcessCandidate> candidates,
        ExpectedSupervisedCore? expected)
    {
        ArgumentNullException.ThrowIfNull(candidates);
        if (expected is null)
        {
            return candidates.Count switch
            {
                0 => new(V2rayNCoreSelectionState.Reloading, null),
                1 => new(V2rayNCoreSelectionState.Ready, candidates[0]),
                _ => new(V2rayNCoreSelectionState.UnsupportedTopology, null),
            };
        }

        var actual = candidates.Where(candidate =>
            HasIdentity(
                candidate,
                expected.Kind,
                expected.ActualPath,
                expected.ActualSha256)).ToArray();
        var shim = candidates.Where(candidate =>
            HasIdentity(
                candidate,
                expected.Kind,
                expected.ShimPath,
                expected.ShimSha256)).ToArray();
        var expectedPids = actual.Select(static item => item.ProcessId)
            .Concat(shim.Select(static item => item.ProcessId))
            .ToHashSet();
        var hasUnexpected = candidates.Any(candidate =>
            !expectedPids.Contains(candidate.ProcessId));

        if (actual.Length == 0
            && shim.Length == 1
            && !hasUnexpected)
        {
            return new(V2rayNCoreSelectionState.Reloading, null);
        }

        if (actual.Length == 1
            && shim.Length == 1
            && !hasUnexpected
            && actual[0].ParentProcessId == shim[0].ProcessId)
        {
            return new(V2rayNCoreSelectionState.Ready, actual[0]);
        }

        return new(V2rayNCoreSelectionState.UnsupportedTopology, null);
    }

    private static bool HasIdentity(
        V2rayNCoreProcessCandidate candidate,
        string expectedKind,
        string expectedPath,
        string expectedSha256) =>
        string.Equals(candidate.Kind, expectedKind, StringComparison.Ordinal)
        && string.Equals(
            Path.GetFullPath(candidate.Path),
            Path.GetFullPath(expectedPath),
            StringComparison.OrdinalIgnoreCase)
        && string.Equals(
            candidate.Sha256,
            expectedSha256,
            StringComparison.OrdinalIgnoreCase);
}
