namespace RoutePilot.Core.Models;

public sealed record NodeConfig(
    Guid Id,
    string Name,
    string Host,
    int? Port,
    string? Note,
    bool Enabled)
{
    public static NodeConfig Create(string name, string host, int? port = null, string? note = null)
        => new(Guid.NewGuid(), name, host, port, note, true);
}
