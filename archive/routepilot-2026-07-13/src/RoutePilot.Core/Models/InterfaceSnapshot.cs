namespace RoutePilot.Core.Models;

public sealed record InterfaceSnapshot(
    string Alias,
    int InterfaceIndex,
    string? Ipv4Address,
    string? Ipv4Gateway,
    int? InterfaceMetric,
    bool IsUp);
