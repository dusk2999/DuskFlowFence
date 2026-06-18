namespace RoutePilot.Core.Models;

public sealed record RouteReconciliationInput(
    RoutePilotConfig Config,
    string HotspotGateway,
    IReadOnlyDictionary<Guid, IReadOnlyList<string>> ResolvedNodeIps,
    IReadOnlyList<ManagedRouteRecord> ExistingManagedRoutes);
