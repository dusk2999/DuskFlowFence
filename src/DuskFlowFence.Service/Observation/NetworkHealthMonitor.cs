using System.Collections.Concurrent;
using System.Collections.Immutable;
using DuskFlowFence.Domain;
using DuskFlowFence.Network.Abstractions;

namespace DuskFlowFence.Service.Observation;

public interface INetworkHealthMonitor
{
    ValueTask<ImmutableDictionary<string, InterfaceHealthFacts>> MeasureAsync(
        NetworkInventorySnapshot inventory,
        CancellationToken cancellationToken = default);
}

public sealed class NetworkHealthMonitor : INetworkHealthMonitor
{
    private readonly IInterfaceProbe _probe;
    private readonly NetworkProbeConfiguration _configuration;
    private readonly ConcurrentDictionary<string, PublicHealthStability> _publicStability = new(
        StringComparer.OrdinalIgnoreCase);

    public NetworkHealthMonitor(
        IInterfaceProbe probe,
        NetworkProbeConfiguration configuration)
    {
        _probe = probe ?? throw new ArgumentNullException(nameof(probe));
        _configuration = configuration
            ?? throw new ArgumentNullException(nameof(configuration));
    }

    public async ValueTask<ImmutableDictionary<string, InterfaceHealthFacts>> MeasureAsync(
        NetworkInventorySnapshot inventory,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(inventory);
        using var concurrency = new SemaphoreSlim(_configuration.MaximumConcurrency);
        var results = new ConcurrentDictionary<string, InterfaceHealthFacts>(
            StringComparer.OrdinalIgnoreCase);
        var tasks = inventory.Interfaces.Select(async snapshot =>
        {
            await concurrency.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                results[snapshot.StableId] = await MeasureInterfaceAsync(
                    snapshot,
                    cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                concurrency.Release();
            }
        });
        await Task.WhenAll(tasks).ConfigureAwait(false);

        var activeIds = inventory.Interfaces
            .Select(static item => item.StableId)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var stableId in _publicStability.Keys)
        {
            if (!activeIds.Contains(stableId))
            {
                _publicStability.TryRemove(stableId, out _);
            }
        }

        return results.ToImmutableDictionary(StringComparer.OrdinalIgnoreCase);
    }

    private async ValueTask<InterfaceHealthFacts> MeasureInterfaceAsync(
        NetworkInterfaceSnapshot snapshot,
        CancellationToken cancellationToken)
    {
        var checkedAt = DateTimeOffset.UtcNow;
        var linkHealth = snapshot.LinkState == NetworkLinkState.Up
            && !snapshot.UnicastAddresses.IsDefaultOrEmpty
                ? HealthStatus.Healthy
                : HealthStatus.Unhealthy;
        if (linkHealth != HealthStatus.Healthy
            || snapshot.IsKnownVirtual
            || snapshot.InterfaceGuid is null)
        {
            ResetPublicHealth(snapshot.StableId);
            return new InterfaceHealthFacts(
                linkHealth,
                HealthStatus.Unknown,
                HealthStatus.Unknown,
                checkedAt);
        }

        InterfaceBinding binding;
        try
        {
            binding = InterfaceBinding.FromSnapshot(snapshot);
        }
        catch (ArgumentException)
        {
            ResetPublicHealth(snapshot.StableId);
            return new InterfaceHealthFacts(
                linkHealth,
                HealthStatus.Unknown,
                HealthStatus.Unknown,
                checkedAt);
        }

        var campusResult = await _probe.ProbeIcmpAsync(
            new IcmpProbeRequest(
                binding,
                _configuration.CampusProbeAddress,
                _configuration.IcmpTimeout),
            cancellationToken).ConfigureAwait(false);
        var publicHealth = MeasurePublicHealth(
            snapshot.StableId,
            snapshot.ConnectivityLevelHint);

        return new InterfaceHealthFacts(
            linkHealth,
            campusResult.Succeeded
                ? HealthStatus.Healthy
                : HealthStatus.Unhealthy,
            publicHealth,
            checkedAt);
    }

    private HealthStatus MeasurePublicHealth(
        string stableId,
        NetworkConnectivityLevelHint connectivityLevel)
    {
        var rawStatus = NetworkConnectivityHealth.ToRawPublicHealth(connectivityLevel);
        if (rawStatus == HealthStatus.Unknown)
        {
            ResetPublicHealth(stableId);
            return HealthStatus.Unknown;
        }

        var next = _publicStability.AddOrUpdate(
            stableId,
            _ => PublicHealthStability.Observe(null, rawStatus),
            (_, previous) => PublicHealthStability.Observe(previous, rawStatus));
        return next.Status;
    }

    private void ResetPublicHealth(string stableId)
    {
        _publicStability.TryRemove(stableId, out _);
    }

    private sealed record PublicHealthStability(
        HealthStatus Status,
        int ConsecutiveSuccesses)
    {
        public static PublicHealthStability Observe(
            PublicHealthStability? previous,
            HealthStatus rawStatus)
        {
            if (rawStatus != HealthStatus.Healthy)
            {
                return new PublicHealthStability(rawStatus, 0);
            }

            if (previous?.Status == HealthStatus.Healthy)
            {
                return previous;
            }

            var successes = checked((previous?.ConsecutiveSuccesses ?? 0) + 1);
            return successes >= 2
                ? new PublicHealthStability(HealthStatus.Healthy, successes)
                : new PublicHealthStability(HealthStatus.Unknown, successes);
        }
    }
}
