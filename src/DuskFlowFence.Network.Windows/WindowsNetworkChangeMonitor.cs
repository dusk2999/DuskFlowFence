using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Threading.Channels;
using DuskFlowFence.Network.Abstractions;
using NetworkChangeSource = System.Net.NetworkInformation.NetworkChange;

namespace DuskFlowFence.Network.Windows;

[SupportedOSPlatform("windows")]
public sealed class WindowsNetworkChangeMonitor : INetworkChangeMonitor
{
    private readonly Channel<DuskFlowFence.Network.Abstractions.NetworkChange> _changes;
    private readonly INetworkInventory _inventory;
    private int _disposed;

    public WindowsNetworkChangeMonitor(INetworkInventory inventory)
    {
        _inventory = inventory ?? throw new ArgumentNullException(nameof(inventory));
        _changes = Channel.CreateBounded<DuskFlowFence.Network.Abstractions.NetworkChange>(
            new BoundedChannelOptions(32)
            {
                FullMode = BoundedChannelFullMode.DropOldest,
                SingleReader = true,
                SingleWriter = false,
            });
        NetworkChangeSource.NetworkAddressChanged += OnNetworkAddressChanged;
        NetworkChangeSource.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;
    }

    public async IAsyncEnumerable<DuskFlowFence.Network.Abstractions.NetworkChange> WatchAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(
            Volatile.Read(ref _disposed) != 0,
            this);

        string? previousPhysicalFingerprint = null;
        try
        {
            previousPhysicalFingerprint = PhysicalNetworkTopologyFingerprint.Create(
                await _inventory.CaptureAsync(cancellationToken).ConfigureAwait(false));
        }
        catch (Exception exception) when (
            exception is not OperationCanceledException ||
            !cancellationToken.IsCancellationRequested)
        {
            // A failed baseline keeps the first event conservative (unknown).
        }

        await foreach (var change in _changes.Reader.ReadAllAsync(cancellationToken))
        {
            bool? affectsPhysicalTopology = null;
            try
            {
                var current = PhysicalNetworkTopologyFingerprint.Create(
                    await _inventory.CaptureAsync(cancellationToken).ConfigureAwait(false));
                affectsPhysicalTopology = previousPhysicalFingerprint is null ||
                    !string.Equals(
                        current,
                        previousPhysicalFingerprint,
                        StringComparison.Ordinal);
                previousPhysicalFingerprint = current;
            }
            catch (Exception exception) when (
                exception is not OperationCanceledException ||
                !cancellationToken.IsCancellationRequested)
            {
                // Unknown is handled as a physical change by the service.
            }

            yield return change with
            {
                AffectsPhysicalTopology = affectsPhysicalTopology,
            };
        }
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            NetworkChangeSource.NetworkAddressChanged -= OnNetworkAddressChanged;
            NetworkChangeSource.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;
            _changes.Writer.TryComplete();
        }

        return ValueTask.CompletedTask;
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs eventArgs)
    {
        _changes.Writer.TryWrite(new NetworkChange(
            NetworkChangeKind.AddressChanged,
            null,
            DateTimeOffset.UtcNow));
    }

    private void OnNetworkAvailabilityChanged(
        object? sender,
        System.Net.NetworkInformation.NetworkAvailabilityEventArgs eventArgs)
    {
        _changes.Writer.TryWrite(new NetworkChange(
            NetworkChangeKind.AvailabilityChanged,
            eventArgs.IsAvailable,
            DateTimeOffset.UtcNow));
    }
}
