using RoutePilot.Core.Models;
using RoutePilot.Core.Services;

namespace RoutePilot.App.Services;

public sealed class SupervisorService
{
    private readonly IRouteCommandExecutor _network;
    private readonly INodeAddressResolver _resolver;
    private CancellationTokenSource? _loopCancellation;
    private Task? _loopTask;

    public bool IsRunning { get; private set; }
    public string LastStatus { get; private set; } = "Stopped";

    public SupervisorService(IRouteCommandExecutor network, INodeAddressResolver resolver)
    {
        _network = network;
        _resolver = resolver;
    }

    public void Start(RoutePilotConfig config, Func<string?> getHotspotGateway)
    {
        if (IsRunning)
        {
            return;
        }

        _loopCancellation = new CancellationTokenSource();
        var token = _loopCancellation.Token;
        IsRunning = true;
        LastStatus = "Supervisor running";
        _loopTask = Task.Run(async () =>
        {
            var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Max(3, config.SupervisorIntervalSeconds)));
            try
            {
                while (await timer.WaitForNextTickAsync(token))
                {
                    try
                    {
                        var gateway = getHotspotGateway();
                        if (string.IsNullOrWhiteSpace(gateway))
                        {
                            LastStatus = "Hotspot gateway unavailable";
                            continue;
                        }

                        await ReconcileOnceAsync(config, gateway, token);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        LastStatus = $"Supervisor tick failed: {ex.GetType().Name}: {ex.Message}";
                    }
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                LastStatus = "Supervisor stopped";
            }
            finally
            {
                timer.Dispose();
                IsRunning = false;
            }
        });
    }

    public async Task StopAsync()
    {
        if (_loopCancellation is null)
        {
            return;
        }

        await _loopCancellation.CancelAsync();
        if (_loopTask is not null)
        {
            await _loopTask.ConfigureAwait(false);
        }

        _loopCancellation.Dispose();
        _loopCancellation = null;
        _loopTask = null;
        IsRunning = false;
        LastStatus = "Stopped";
    }

    public async Task<IReadOnlyList<RouteOperation>> ReconcileOnceAsync(RoutePilotConfig config, string hotspotGateway, CancellationToken cancellationToken)
    {
        var resolved = new Dictionary<Guid, IReadOnlyList<string>>();
        foreach (var node in config.Nodes.Where(node => node.Enabled))
        {
            resolved[node.Id] = await _resolver.ResolveAsync(node.Host, cancellationToken);
        }

        var operations = RouteReconciler.Plan(new RouteReconciliationInput(config, hotspotGateway, resolved, config.ManagedRoutes));
        foreach (var remove in operations.OfType<RouteOperation.RemoveRoute>())
        {
            var result = await _network.RemoveRouteAsync(remove.DestinationPrefix, remove.InterfaceIndex, remove.NextHop, remove.StoreMode, cancellationToken);
            if (result.ExitCode == 0)
            {
                config.ManagedRoutes.RemoveAll(route => MatchesRoute(route, remove));
            }
        }

        foreach (var add in operations.OfType<RouteOperation.AddRoute>())
        {
            var result = await _network.AddRouteAsync(add.DestinationPrefix, add.InterfaceIndex, add.NextHop, add.StoreMode, cancellationToken);
            if (result.ExitCode == 0 && !config.ManagedRoutes.Any(route => MatchesRoute(route, add)))
            {
                config.ManagedRoutes.Add(new ManagedRouteRecord(add.NodeId, add.DestinationPrefix, add.InterfaceIndex, add.NextHop, add.StoreMode, DateTimeOffset.UtcNow));
            }
        }

        LastStatus = $"{operations.Count} operation(s) planned";
        return operations;
    }

    private static bool MatchesRoute(ManagedRouteRecord route, RouteOperation.AddRoute operation)
        => route.NodeId == operation.NodeId
            && StringComparer.OrdinalIgnoreCase.Equals(route.DestinationPrefix, operation.DestinationPrefix)
            && route.InterfaceIndex == operation.InterfaceIndex
            && StringComparer.OrdinalIgnoreCase.Equals(route.NextHop, operation.NextHop)
            && route.StoreMode == operation.StoreMode;

    private static bool MatchesRoute(ManagedRouteRecord route, RouteOperation.RemoveRoute operation)
        => route.NodeId == operation.NodeId
            && StringComparer.OrdinalIgnoreCase.Equals(route.DestinationPrefix, operation.DestinationPrefix)
            && route.InterfaceIndex == operation.InterfaceIndex
            && StringComparer.OrdinalIgnoreCase.Equals(route.NextHop, operation.NextHop)
            && route.StoreMode == operation.StoreMode;
}
