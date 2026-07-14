using System.Collections.Immutable;
using DuskFlowFence.Domain;
using DuskFlowFence.Network.Abstractions;
using DuskFlowFence.Service.Observation;

namespace DuskFlowFence.Service.Runtime;

public sealed class SettingsAwareNetworkHealthMonitor : INetworkHealthMonitor
{
    private readonly IInterfaceProbe _probe;
    private readonly IServiceSettings _settings;
    private readonly object _gate = new();
    private long _revision = -1;
    private NetworkHealthMonitor? _monitor;

    public SettingsAwareNetworkHealthMonitor(
        IInterfaceProbe probe,
        IServiceSettings settings)
    {
        _probe = probe ?? throw new ArgumentNullException(nameof(probe));
        _settings = settings ?? throw new ArgumentNullException(nameof(settings));
    }

    public ValueTask<ImmutableDictionary<string, InterfaceHealthFacts>> MeasureAsync(
        NetworkInventorySnapshot inventory,
        CancellationToken cancellationToken = default)
    {
        return GetMonitor().MeasureAsync(inventory, cancellationToken);
    }

    private NetworkHealthMonitor GetMonitor()
    {
        var current = _settings.Current;
        lock (_gate)
        {
            if (_monitor is not null && _revision == current.Revision)
            {
                return _monitor;
            }

            _monitor = new NetworkHealthMonitor(
                _probe,
                new NetworkProbeConfiguration(
                    new Uri(current.Settings.CampusProbeUri, UriKind.Absolute),
                    TimeSpan.FromSeconds(2)));
            _revision = current.Revision;
            return _monitor;
        }
    }
}
