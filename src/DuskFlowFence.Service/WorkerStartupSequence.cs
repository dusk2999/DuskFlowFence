using DuskFlowFence.Service.Coordination;
using DuskFlowFence.Service.Runtime;

namespace DuskFlowFence.Service;

internal static class WorkerStartupSequence
{
    public static async Task RunAsync(
        IProtectionActionExecutor actionExecutor,
        Func<CancellationToken, ValueTask> validateRuntimeComponents,
        Func<CancellationToken, ValueTask> initializeFingerprintSecret,
        IServiceSettings settings,
        Func<CancellationToken, Task> runRuntime,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(actionExecutor);
        ArgumentNullException.ThrowIfNull(validateRuntimeComponents);
        ArgumentNullException.ThrowIfNull(initializeFingerprintSecret);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(runRuntime);

        // Durable state owns startup ordering.  None of the settings JSON,
        // DPAPI secret, component files, network inventory, or v2rayN runtime
        // may be consulted until the previous session has been restored (or
        // its conflict has been durably retained by the recovery executor).
        await actionExecutor.RecoverUnfinishedSessionAsync(cancellationToken)
            .ConfigureAwait(false);
        await validateRuntimeComponents(cancellationToken).ConfigureAwait(false);
        await initializeFingerprintSecret(cancellationToken).ConfigureAwait(false);
        await settings.InitializeAsync(cancellationToken).ConfigureAwait(false);
        await runRuntime(cancellationToken).ConfigureAwait(false);
    }
}
