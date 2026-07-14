namespace DuskFlowFence.Network.Abstractions;

public interface INetworkInventory
{
    ValueTask<NetworkInventorySnapshot> CaptureAsync(
        CancellationToken cancellationToken = default);
}

public sealed record NetworkChange(
    NetworkChangeKind Kind,
    bool? IsNetworkAvailable,
    DateTimeOffset ObservedAt)
{
    /// <summary>
    /// True when the physical egress inventory changed, false when the event
    /// was limited to known virtual/TUN state, and null when classification
    /// could not be proved. Unknown remains conservative at the caller.
    /// </summary>
    public bool? AffectsPhysicalTopology { get; init; }
}

public interface INetworkChangeMonitor : IAsyncDisposable
{
    IAsyncEnumerable<NetworkChange> WatchAsync(
        CancellationToken cancellationToken = default);
}
