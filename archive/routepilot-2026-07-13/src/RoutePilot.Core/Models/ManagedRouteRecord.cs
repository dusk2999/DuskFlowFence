namespace RoutePilot.Core.Models;

public sealed record ManagedRouteRecord(
    Guid NodeId,
    string DestinationPrefix,
    int InterfaceIndex,
    string NextHop,
    RouteStoreMode StoreMode,
    DateTimeOffset CreatedAt);
