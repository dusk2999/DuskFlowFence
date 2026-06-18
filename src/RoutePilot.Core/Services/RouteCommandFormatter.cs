using RoutePilot.Core.Models;

namespace RoutePilot.Core.Services;

public static class RouteCommandFormatter
{
    public static string NewRouteCommand(string destinationPrefix, int interfaceIndex, string nextHop, RouteStoreMode storeMode)
        => $"New-NetRoute -DestinationPrefix '{Escape(destinationPrefix)}' -InterfaceIndex {interfaceIndex} -NextHop '{Escape(nextHop)}' -RouteMetric 1 -PolicyStore {storeMode}";

    public static string RemoveRouteCommand(string destinationPrefix, int interfaceIndex, string nextHop, RouteStoreMode storeMode)
        => $"Remove-NetRoute -DestinationPrefix '{Escape(destinationPrefix)}' -InterfaceIndex {interfaceIndex} -NextHop '{Escape(nextHop)}' -PolicyStore {storeMode} -Confirm:$false -ErrorAction SilentlyContinue";

    public static string SetMetricCommand(int interfaceIndex, int metric)
        => $"Set-NetIPInterface -InterfaceIndex {interfaceIndex} -AddressFamily IPv4 -InterfaceMetric {metric}";

    private static string Escape(string value) => value.Replace("'", "''", StringComparison.Ordinal);
}
