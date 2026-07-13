using RoutePilot.Core.Models;
using RoutePilot.Core.Services;

namespace RoutePilot.App.Services;

public sealed class WindowsNetworkService : IRouteCommandExecutor
{
    private readonly PowerShellRunner _runner;

    public WindowsNetworkService(PowerShellRunner runner)
    {
        _runner = runner;
    }

    public Task<PowerShellResult> AddRouteAsync(string destinationPrefix, int interfaceIndex, string nextHop, RouteStoreMode storeMode, CancellationToken cancellationToken)
        => _runner.RunAsync(RouteCommandFormatter.NewRouteCommand(destinationPrefix, interfaceIndex, nextHop, storeMode), cancellationToken);

    public Task<PowerShellResult> RemoveRouteAsync(string destinationPrefix, int interfaceIndex, string nextHop, RouteStoreMode storeMode, CancellationToken cancellationToken)
        => _runner.RunAsync(RouteCommandFormatter.RemoveRouteCommand(destinationPrefix, interfaceIndex, nextHop, storeMode), cancellationToken);

    public Task<PowerShellResult> SetMetricAsync(int interfaceIndex, int metric, CancellationToken cancellationToken)
        => _runner.RunAsync(RouteCommandFormatter.SetMetricCommand(interfaceIndex, metric), cancellationToken);
}
