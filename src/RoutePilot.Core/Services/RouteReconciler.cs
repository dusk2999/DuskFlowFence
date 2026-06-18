using RoutePilot.Core.Models;

namespace RoutePilot.Core.Services;

public static class RouteReconciler
{
    public static IReadOnlyList<RouteOperation> Plan(RouteReconciliationInput input)
    {
        var operations = new List<RouteOperation>();
        if (input.Config.HotspotInterfaceIndex is not { } hotspotIndex)
        {
            operations.Add(new RouteOperation.ReportWarning(null, "Hotspot interface is not selected."));
            return operations;
        }

        var existingRoutes = input.ExistingManagedRoutes
            .Select(RouteIdentity.From)
            .ToHashSet();
        var desired = new HashSet<RouteIdentity>();

        foreach (var node in input.Config.Nodes.Where(node => node.Enabled))
        {
            if (!input.ResolvedNodeIps.TryGetValue(node.Id, out var ips))
            {
                continue;
            }

            foreach (var ip in ips.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (IpAddressClassifier.IsUnsafeRouteTarget(ip))
                {
                    operations.Add(new RouteOperation.ReportWarning(node.Id, $"Skipping unsafe route target {ip}."));
                    continue;
                }

                var prefix = $"{ip}/32";
                var identity = RouteIdentity.Create(node.Id, prefix, hotspotIndex, input.HotspotGateway, input.Config.StoreMode);
                desired.Add(identity);

                if (!existingRoutes.Contains(identity))
                {
                    operations.Add(new RouteOperation.AddRoute(node.Id, prefix, hotspotIndex, input.HotspotGateway, input.Config.StoreMode));
                }
            }
        }

        foreach (var route in input.ExistingManagedRoutes)
        {
            if (!desired.Contains(RouteIdentity.From(route)))
            {
                operations.Add(new RouteOperation.RemoveRoute(route.NodeId, route.DestinationPrefix, route.InterfaceIndex, route.NextHop, route.StoreMode));
            }
        }

        return operations;
    }

    private sealed record RouteIdentity(Guid NodeId, string DestinationPrefix, int InterfaceIndex, string NextHop, RouteStoreMode StoreMode)
    {
        public static RouteIdentity Create(Guid nodeId, string destinationPrefix, int interfaceIndex, string nextHop, RouteStoreMode storeMode)
            => new(nodeId, Normalize(destinationPrefix), interfaceIndex, Normalize(nextHop), storeMode);

        public static RouteIdentity From(ManagedRouteRecord route)
            => Create(route.NodeId, route.DestinationPrefix, route.InterfaceIndex, route.NextHop, route.StoreMode);

        private static string Normalize(string value)
            => value.ToUpperInvariant();
    }
}
