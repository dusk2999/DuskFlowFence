namespace RoutePilot.Core.Services;

public interface INodeAddressResolver
{
    Task<IReadOnlyList<string>> ResolveAsync(string host, CancellationToken cancellationToken);
}
