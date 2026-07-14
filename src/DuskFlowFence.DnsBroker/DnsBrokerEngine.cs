using System.Net.Sockets;
using System.Security.Authentication;

namespace DuskFlowFence.DnsBroker;

public sealed record DnsResolutionResult(
    byte[] Response,
    long Generation,
    DnsQueryClassification? Classification,
    bool FromCache);

public sealed class DnsBrokerEngine : IDisposable
{
    private readonly ICampusDnsTransport _campusTransport;
    private readonly IExternalDnsTransport _externalTransport;
    private readonly DnsResponseCache _cache;
    private readonly SemaphoreSlim _queryLimit;
    private readonly object _policyLock = new();
    private readonly List<CancellationTokenSource> _retiredPolicyCancellations = [];
    private PolicyState _policyState;
    private bool _disposed;

    public DnsBrokerEngine(
        DnsPolicySnapshot initialPolicy,
        ICampusDnsTransport campusTransport,
        IExternalDnsTransport externalTransport,
        int maximumConcurrentQueries = 256,
        int maximumCacheEntries = 4096,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(initialPolicy);
        if (maximumConcurrentQueries is < 1 or > 4096)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maximumConcurrentQueries),
                "Concurrent DNS query limit must be between 1 and 4096.");
        }

        _campusTransport = campusTransport ?? throw new ArgumentNullException(nameof(campusTransport));
        _externalTransport = externalTransport ?? throw new ArgumentNullException(nameof(externalTransport));
        _cache = new DnsResponseCache(maximumCacheEntries, timeProvider);
        _queryLimit = new SemaphoreSlim(maximumConcurrentQueries, maximumConcurrentQueries);
        _policyState = new PolicyState(initialPolicy, new CancellationTokenSource());
    }

    public long CurrentGeneration => Volatile.Read(ref _policyState).Policy.Generation;

    public bool IsCurrentGeneration(long generation)
    {
        return CurrentGeneration == generation;
    }

    public void UpdatePolicy(DnsPolicySnapshot nextPolicy)
    {
        ArgumentNullException.ThrowIfNull(nextPolicy);
        lock (_policyLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var current = _policyState;
            if (nextPolicy.Generation <= current.Policy.Generation)
            {
                throw new InvalidOperationException("DNS policy generation must increase monotonically.");
            }

            var next = new PolicyState(nextPolicy, new CancellationTokenSource());
            Volatile.Write(ref _policyState, next);
            _cache.Clear();
            current.Cancellation.Cancel();
            _retiredPolicyCancellations.Add(current.Cancellation);
        }
    }

    public async ValueTask<DnsResolutionResult> ResolveAsync(
        ReadOnlyMemory<byte> wireQuery,
        int maximumQueryLength,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        DnsQuery? query = null;
        try
        {
            query = DnsProtocol.ParseQuery(wireQuery.Span, maximumQueryLength);
        }
        catch (DnsProtocolException exception)
        {
            return new DnsResolutionResult(
                DnsProtocol.CreateErrorResponse(wireQuery.Span, query, exception.ResponseCode),
                CurrentGeneration,
                null,
                false);
        }

        var state = Volatile.Read(ref _policyState);
        var policy = state.Policy;
        var classification = policy.Classify(query.Name);
        if (!policy.ExternalRoute.IsEnabled && query.Type is 28 or 64 or 65)
        {
            return CreateServerFailure(query, policy.Generation, classification);
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken,
            state.Cancellation.Token);
        timeout.CancelAfter(policy.QueryTimeout);

        var entered = false;
        try
        {
            await _queryLimit.WaitAsync(timeout.Token).ConfigureAwait(false);
            entered = true;

            var key = new DnsCacheKey(
                policy.Generation,
                classification,
                query.Name,
                query.Type,
                query.Class,
                Convert.ToHexString(query.WireBytes.AsSpan(2)));
            if (IsCacheEnabled(policy, classification) &&
                _cache.TryGet(key, query.TransactionId, out var cachedResponse))
            {
                if (!IsCurrentState(state))
                {
                    return CreateServerFailure(query, CurrentGeneration, classification);
                }

                return new DnsResolutionResult(
                    cachedResponse,
                    policy.Generation,
                    classification,
                    true);
            }

            byte[] upstreamResponse;
            if (classification == DnsQueryClassification.CampusInternal)
            {
                if (policy.CampusRoute is null)
                {
                    return CreateServerFailure(query, policy.Generation, classification);
                }

                upstreamResponse = await _campusTransport.QueryAsync(
                        query,
                        policy.CampusRoute,
                        timeout.Token)
                    .ConfigureAwait(false);
            }
            else
            {
                if (!policy.ExternalRoute.IsEnabled)
                {
                    return CreateServerFailure(query, policy.Generation, classification);
                }

                upstreamResponse = await _externalTransport.QueryAsync(
                        query,
                        policy.ExternalRoute,
                        timeout.Token)
                    .ConfigureAwait(false);
            }

            var analysis = DnsProtocol.ValidateResponse(
                query,
                upstreamResponse,
                policy.MaximumCacheTtl);
            if (!policy.ExternalRoute.IsEnabled && analysis.ContainsIpv6Path)
            {
                return CreateServerFailure(query, policy.Generation, classification);
            }

            if (!IsCurrentState(state))
            {
                return CreateServerFailure(query, CurrentGeneration, classification);
            }

            if (IsCacheEnabled(policy, classification))
            {
                _cache.Store(key, analysis);
            }

            return new DnsResolutionResult(
                analysis.CreateCappedResponse(query.TransactionId),
                policy.Generation,
                classification,
                false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return CreateServerFailure(query, CurrentGeneration, classification);
        }
        catch (Exception exception) when (
            exception is DnsTransportException or
                DnsProtocolException or
                SocketException or
                IOException or
                AuthenticationException)
        {
            return CreateServerFailure(query, CurrentGeneration, classification);
        }
        finally
        {
            if (entered)
            {
                _queryLimit.Release();
            }
        }
    }

    public void Dispose()
    {
        lock (_policyLock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _policyState.Cancellation.Cancel();
            _policyState.Cancellation.Dispose();
            foreach (var cancellation in _retiredPolicyCancellations)
            {
                cancellation.Dispose();
            }

            _retiredPolicyCancellations.Clear();
            _cache.Clear();
            _queryLimit.Dispose();
        }
    }

    private static bool IsCacheEnabled(
        DnsPolicySnapshot policy,
        DnsQueryClassification classification)
    {
        if (policy.MaximumCacheTtl <= TimeSpan.Zero)
        {
            return false;
        }

        return classification == DnsQueryClassification.CampusInternal ||
               policy.ExternalRoute.Endpoint?.CacheEnabled == true;
    }

    private static DnsResolutionResult CreateServerFailure(
        DnsQuery query,
        long generation,
        DnsQueryClassification classification)
    {
        return new DnsResolutionResult(
            DnsProtocol.CreateErrorResponse(query.WireBytes, query, DnsResponseCode.ServerFailure),
            generation,
            classification,
            false);
    }

    private bool IsCurrentState(PolicyState state)
    {
        return ReferenceEquals(Volatile.Read(ref _policyState), state) &&
               !state.Cancellation.IsCancellationRequested;
    }

    private sealed record PolicyState(DnsPolicySnapshot Policy, CancellationTokenSource Cancellation);
}
