namespace DuskFlowFence.Service.Coordination;

internal static class PeriodicReconciliationLoop
{
    public static async Task RunAsync(
        Func<CancellationToken, ValueTask<bool>> waitForNextTickAsync,
        Action queueObservation,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(waitForNextTickAsync);
        ArgumentNullException.ThrowIfNull(queueObservation);

        while (await waitForNextTickAsync(cancellationToken).ConfigureAwait(false))
        {
            queueObservation();
        }
    }
}
