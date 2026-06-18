namespace RoutePilot.Core.Models;

public sealed class RoutePilotConfig
{
    public string? CampusInterfaceAlias { get; set; }
    public int? CampusInterfaceIndex { get; set; }
    public string? HotspotInterfaceAlias { get; set; }
    public int? HotspotInterfaceIndex { get; set; }
    public int CampusMetric { get; set; } = 10;
    public int HotspotMetric { get; set; } = 80;
    public RouteStoreMode StoreMode { get; set; } = RouteStoreMode.ActiveStore;
    public int DnsRefreshSeconds { get; set; } = 300;
    public int SupervisorIntervalSeconds { get; set; } = 10;
    public bool RestoreOnGatewayChange { get; set; } = true;
    public bool RestoreOnRouteLoss { get; set; } = true;
    public List<NodeConfig> Nodes { get; set; } = [];
    public List<ManagedRouteRecord> ManagedRoutes { get; set; } = [];
}
