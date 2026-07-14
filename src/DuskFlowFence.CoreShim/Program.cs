using DuskFlowFence.CoreShim;
using DuskFlowFence.V2rayN.Abstractions.Supervision;

const int configurationExitCode = 78;
const int softwareExitCode = 70;
const int canceledExitCode = 130;

using var shutdown = new CancellationTokenSource();
Console.CancelKeyPress += (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    shutdown.Cancel();
};

try
{
    var processPath = Environment.ProcessPath
        ?? throw new CoreSupervisionException(
            "missing_process_path",
            "The CoreShim executable path is unavailable.");
    using var session = AdjacentCoreShimSession.HasAnySessionEnvironment(
        Environment.GetEnvironmentVariable)
        ? CoreShimSessionSettings.FromEnvironment(Environment.GetEnvironmentVariable)
        : await AdjacentCoreShimSession.LoadAsync(processPath, shutdown.Token)
            .ConfigureAwait(false);
    var command = V2rayN7234CoreCommand.Parse(session.CoreKind, args, Environment.CurrentDirectory);
    var runner = new CoreShimRunner(
        new CoreApprovalPipeClient(TimeSpan.FromSeconds(10)),
        new SupervisedCoreProcessHost(Console.OpenStandardOutput(), Console.OpenStandardError()),
        new WindowsCoreProcessIdentitySource());

    return await runner.RunAsync(session, command, shutdown.Token).ConfigureAwait(false);
}
catch (OperationCanceledException) when (shutdown.IsCancellationRequested)
{
    return canceledExitCode;
}
catch (CoreSupervisionException exception)
{
    Console.Error.WriteLine($"DuskFlowFence CoreShim blocked the core launch: {exception.ErrorCode}.");
    return configurationExitCode;
}
catch (Exception exception)
{
    Console.Error.WriteLine($"DuskFlowFence CoreShim failed closed: {exception.GetType().Name}.");
    return softwareExitCode;
}
