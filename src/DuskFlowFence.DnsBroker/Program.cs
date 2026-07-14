using System.Net.Sockets;
using DuskFlowFence.DnsBroker;

const int successExitCode = 0;
const int usageExitCode = 64;
const int dataErrorExitCode = 65;
const int unavailableExitCode = 69;
const int softwareExitCode = 70;

DnsBrokerCommandLine commandLine;
try
{
    commandLine = DnsBrokerCommandLine.Parse(args);
}
catch (DnsBrokerCommandLineException exception)
{
    Console.Error.WriteLine(exception.Message);
    Console.Error.WriteLine(DnsBrokerCommandLine.Usage);
    return usageExitCode;
}

if (commandLine.ShowHelp)
{
    Console.Out.WriteLine(DnsBrokerCommandLine.Usage);
    return successExitCode;
}

DnsBrokerRuntimeConfiguration configuration;
try
{
    configuration = await SessionConfigurationLoader.LoadAsync(commandLine.SessionConfigurationPath!)
        .ConfigureAwait(false);
}
catch (SessionConfigurationException exception)
{
    Console.Error.WriteLine($"DNS Broker 会话配置无效：{exception.Message}");
    return dataErrorExitCode;
}

using var shutdown = new CancellationTokenSource();
Console.CancelKeyPress += (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    shutdown.Cancel();
};

var socketFactory = new BoundSocketFactory();
using var engine = new DnsBrokerEngine(
    configuration.Policy,
    new CampusDnsTransport(socketFactory),
    new DohDnsTransport(socketFactory),
    configuration.MaximumConcurrentQueries,
    configuration.MaximumCacheEntries);
await using var server = new DnsBrokerServer(
    engine,
    configuration.ServerOptions,
    static message => Console.Error.WriteLine(message));

try
{
    await server.StartAsync(shutdown.Token).ConfigureAwait(false);
    Console.Out.WriteLine($"READY loopback:{server.ListenPort} generation:{engine.CurrentGeneration}");
    await server.Completion.ConfigureAwait(false);
    return successExitCode;
}
catch (OperationCanceledException) when (shutdown.IsCancellationRequested)
{
    return successExitCode;
}
catch (SocketException exception)
{
    Console.Error.WriteLine($"DNS Broker 无法监听回环或绑定指定出口：{exception.SocketErrorCode}。");
    return unavailableExitCode;
}
catch (Exception exception)
{
    Console.Error.WriteLine($"DNS Broker 意外终止：{exception.GetType().Name}。");
    return softwareExitCode;
}
