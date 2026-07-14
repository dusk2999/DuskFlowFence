using System.Net.Sockets;
using DuskFlowFence.DirectRelay;
using DuskFlowFence.Network.Abstractions.Routing;
using DuskFlowFence.Network.Windows;

const int successExitCode = 0;
const int usageExitCode = 64;
const int unavailableExitCode = 69;
const int softwareExitCode = 70;

RelayCommandLineOptions commandLine;
try
{
    commandLine = RelayCommandLineOptions.Parse(args);
}
catch (RelayCommandLineException exception)
{
    Console.Error.WriteLine(exception.Message);
    Console.Error.WriteLine(RelayCommandLineOptions.Usage);
    return usageExitCode;
}

if (commandLine.ShowHelp)
{
    Console.Out.WriteLine(RelayCommandLineOptions.Usage);
    return successExitCode;
}

using var shutdown = new CancellationTokenSource();
Console.CancelKeyPress += (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    shutdown.Cancel();
};

RelayRuntimeConfiguration configuration;
try
{
    configuration = await RelaySessionConfigurationLoader.LoadAsync(
        commandLine.SessionConfigurationPath!,
        shutdown.Token).ConfigureAwait(false);
}
catch (RelaySessionConfigurationException exception)
{
    Console.Error.WriteLine($"Direct Relay 无法加载受保护的会话配置：{exception.Message}");
    return usageExitCode;
}

using (configuration)
using (var policyManager = new RelayPolicyManager(configuration.Policy))
{
    var resolver = new BrokerDnsResolver(
        configuration.DnsBrokerEndPoint,
        configuration.DnsQueryTimeout);
    var connector = new BoundSocketConnector(
        resolver,
        new RouteAwareOutboundBindingVerifier(
            new RouteExitVerifier(new WindowsBestRouteResolver())));
    await using var server = new Socks5RelayServer(
        configuration.ListenEndPoint,
        connector,
        connector,
        policyManager,
        configuration.CredentialVerifier,
        configuration.ServerOptions,
        static message => Console.Error.WriteLine(message));
    var policyMonitor = new RelayPolicyFileMonitor(
        commandLine.SessionConfigurationPath!,
        configuration,
        policyManager,
        static message => Console.Error.WriteLine(message));

    try
    {
        await server.StartAsync(shutdown.Token).ConfigureAwait(false);
        Console.Out.WriteLine($"LISTENING {server.ListenEndPoint}");
        var monitorTask = policyMonitor.RunAsync(shutdown.Token);
        var completed = await Task.WhenAny(server.Completion, monitorTask).ConfigureAwait(false);
        if (!shutdown.IsCancellationRequested && completed.IsFaulted)
        {
            await completed.ConfigureAwait(false);
        }

        shutdown.Cancel();
        await server.Completion.ConfigureAwait(false);
        try
        {
            await monitorTask.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (shutdown.IsCancellationRequested)
        {
        }

        return successExitCode;
    }
    catch (OperationCanceledException) when (shutdown.IsCancellationRequested)
    {
        return successExitCode;
    }
    catch (SocketException exception)
    {
        Console.Error.WriteLine($"Direct Relay 无法监听或连接指定网络接口：{exception.SocketErrorCode}。");
        return unavailableExitCode;
    }
    catch (OutboundBindingException exception)
    {
        Console.Error.WriteLine($"Direct Relay 无法绑定指定网络接口：{exception.Message}");
        return unavailableExitCode;
    }
    catch (Exception exception)
    {
        Console.Error.WriteLine($"Direct Relay 意外终止：{exception.GetType().Name}。");
        return softwareExitCode;
    }
}
