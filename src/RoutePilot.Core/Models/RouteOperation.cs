namespace RoutePilot.Core.Models;

public abstract record RouteOperation
{
    public sealed record AddRoute(Guid NodeId, string DestinationPrefix, int InterfaceIndex, string NextHop, RouteStoreMode StoreMode) : RouteOperation;
    public sealed record RemoveRoute(Guid NodeId, string DestinationPrefix, int InterfaceIndex, string NextHop, RouteStoreMode StoreMode) : RouteOperation;
    public sealed record ReportWarning(Guid? NodeId, string Message) : RouteOperation;
}
