namespace DuskFlowFence.Service.Runtime;

internal static class EmergencyCoreStopSequence
{
    internal static async ValueTask RunAsync(
        Func<Task> stopApprovalLoop,
        IEnumerable<string> approvedExecutablePaths,
        Func<string, CancellationToken, ValueTask> terminateExactPath,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stopApprovalLoop);
        ArgumentNullException.ThrowIfNull(approvedExecutablePaths);
        ArgumentNullException.ThrowIfNull(terminateExactPath);

        var failures = new List<Exception>();
        try
        {
            await stopApprovalLoop().ConfigureAwait(false);
        }
        catch (Exception exception) when (
            exception is not OperationCanceledException
            || !cancellationToken.IsCancellationRequested)
        {
            failures.Add(exception);
        }

        var attemptedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var candidate in approvedExecutablePaths)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                ArgumentException.ThrowIfNullOrWhiteSpace(candidate);
                if (!Path.IsPathFullyQualified(candidate))
                {
                    throw new ArgumentException(
                        "An emergency core path must be absolute.",
                        nameof(approvedExecutablePaths));
                }

                var path = Path.GetFullPath(candidate);
                if (attemptedPaths.Add(path))
                {
                    await terminateExactPath(path, cancellationToken)
                        .ConfigureAwait(false);
                }
            }
            catch (Exception exception) when (
                exception is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested)
            {
                failures.Add(exception);
            }
        }

        if (failures.Count == 1)
        {
            throw failures[0];
        }

        if (failures.Count > 1)
        {
            throw new AggregateException(
                "The emergency core stop could not confirm every independent stop operation.",
                failures);
        }
    }
}
