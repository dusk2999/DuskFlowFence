using DuskFlowFence.Domain;

namespace DuskFlowFence.Service.Runtime;

internal static class V2rayNObservationStabilizer
{
    public static async ValueTask<V2rayNRuntimeObservation> WaitForStableAsync(
        V2rayNRuntimeObservation initial,
        Func<CancellationToken, ValueTask<V2rayNRuntimeObservation>> inspectAgain,
        TimeProvider timeProvider,
        int maximumRetries,
        TimeSpan retryDelay,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(initial);
        ArgumentNullException.ThrowIfNull(inspectAgain);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentOutOfRangeException.ThrowIfNegative(maximumRetries);
        if (retryDelay < TimeSpan.Zero || retryDelay > TimeSpan.FromSeconds(5))
        {
            throw new ArgumentOutOfRangeException(nameof(retryDelay));
        }

        var current = initial;
        for (var attempt = 0;
             attempt < maximumRetries &&
             IsTransient(current.Status);
             attempt++)
        {
            await Task.Delay(retryDelay, timeProvider, cancellationToken)
                .ConfigureAwait(false);
            current = await inspectAgain(cancellationToken).ConfigureAwait(false);
        }

        return current;
    }

    private static bool IsTransient(V2rayNRuntimeStatus status) => status is
        V2rayNRuntimeStatus.ConfigurationChanging or
        V2rayNRuntimeStatus.TunDisabled;
}
