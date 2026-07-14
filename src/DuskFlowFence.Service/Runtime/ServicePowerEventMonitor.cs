using System.Threading.Channels;
using Microsoft.Win32;

namespace DuskFlowFence.Service.Runtime;

public enum ServicePowerEvent
{
    Suspending,
    Resumed,
}

public interface IServicePowerEventMonitor : IAsyncDisposable
{
    IAsyncEnumerable<ServicePowerEvent> WatchAsync(
        CancellationToken cancellationToken = default);
}

public sealed class WindowsServicePowerEventMonitor : IServicePowerEventMonitor
{
    private readonly Channel<ServicePowerEvent> _events = Channel.CreateBounded<ServicePowerEvent>(
        new BoundedChannelOptions(8)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false,
        });
    private int _disposed;

    public WindowsServicePowerEventMonitor()
    {
        SystemEvents.PowerModeChanged += OnPowerModeChanged;
    }

    public IAsyncEnumerable<ServicePowerEvent> WatchAsync(
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(
            Volatile.Read(ref _disposed) != 0,
            this);
        return _events.Reader.ReadAllAsync(cancellationToken);
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            SystemEvents.PowerModeChanged -= OnPowerModeChanged;
            _events.Writer.TryComplete();
        }

        return ValueTask.CompletedTask;
    }

    private void OnPowerModeChanged(object sender, PowerModeChangedEventArgs eventArgs)
    {
        var powerEvent = eventArgs.Mode switch
        {
            PowerModes.Suspend => ServicePowerEvent.Suspending,
            PowerModes.Resume => ServicePowerEvent.Resumed,
            _ => (ServicePowerEvent?)null,
        };
        if (powerEvent is not null)
        {
            _events.Writer.TryWrite(powerEvent.Value);
        }
    }
}
