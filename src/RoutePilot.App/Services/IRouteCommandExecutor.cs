using RoutePilot.Core.Models;

namespace RoutePilot.App.Services;

public interface IRouteCommandExecutor
{
    Task<PowerShellResult> AddRouteAsync(string destinationPrefix, int interfaceIndex, string nextHop, RouteStoreMode storeMode, CancellationToken cancellationToken);

    Task<PowerShellResult> RemoveRouteAsync(string destinationPrefix, int interfaceIndex, string nextHop, RouteStoreMode storeMode, CancellationToken cancellationToken);
}
