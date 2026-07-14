using System.Collections.Concurrent;

namespace DuskFlowFence.DnsBroker;

internal readonly record struct DnsCacheKey(
    long Generation,
    DnsQueryClassification Classification,
    string Name,
    ushort Type,
    ushort Class,
    string WireVariant);

internal sealed class DnsResponseCache
{
    private readonly ConcurrentDictionary<DnsCacheKey, CacheEntry> _entries = new();
    private readonly Queue<DnsCacheKey> _insertionOrder = new();
    private readonly object _writeLock = new();
    private readonly TimeProvider _timeProvider;
    private readonly int _maximumEntries;

    public DnsResponseCache(int maximumEntries, TimeProvider? timeProvider = null)
    {
        if (maximumEntries is < 1 or > 65_536)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumEntries));
        }

        _maximumEntries = maximumEntries;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public bool TryGet(DnsCacheKey key, ushort transactionId, out byte[] response)
    {
        if (!_entries.TryGetValue(key, out var entry))
        {
            response = [];
            return false;
        }

        var elapsed = _timeProvider.GetUtcNow() - entry.StoredAt;
        var elapsedSeconds = elapsed <= TimeSpan.Zero
            ? 0U
            : (uint)Math.Min(uint.MaxValue, Math.Ceiling(elapsed.TotalSeconds));
        if (elapsedSeconds >= entry.CacheSeconds)
        {
            _entries.TryRemove(key, out CacheEntry? _);
            response = [];
            return false;
        }

        response = (byte[])entry.WireBytes.Clone();
        DnsProtocol.WriteUInt16(response, 0, transactionId);
        foreach (var field in entry.TtlFields)
        {
            var remaining = field.InitialSeconds > elapsedSeconds
                ? field.InitialSeconds - elapsedSeconds
                : 0;
            DnsProtocol.WriteUInt32(response, field.Offset, remaining);
        }

        return true;
    }

    public void Store(DnsCacheKey key, DnsResponseAnalysis analysis)
    {
        ArgumentNullException.ThrowIfNull(analysis);
        if (analysis.CacheSeconds == 0)
        {
            return;
        }

        var wireBytes = analysis.CreateCappedResponse(0);

        lock (_writeLock)
        {
            var isNewEntry = !_entries.ContainsKey(key);
            while (isNewEntry && _entries.Count >= _maximumEntries)
            {
                if (!_insertionOrder.TryDequeue(out var oldestKey))
                {
                    _entries.Clear();
                    break;
                }

                _entries.TryRemove(oldestKey, out CacheEntry? _);
            }

            _entries[key] = new CacheEntry(
                wireBytes,
                analysis.TtlFields.ToArray(),
                analysis.CacheSeconds,
                _timeProvider.GetUtcNow());
            if (isNewEntry)
            {
                _insertionOrder.Enqueue(key);
            }
        }
    }

    public void Clear()
    {
        lock (_writeLock)
        {
            _entries.Clear();
            _insertionOrder.Clear();
        }
    }

    private sealed record CacheEntry(
        byte[] WireBytes,
        IReadOnlyList<DnsTtlField> TtlFields,
        uint CacheSeconds,
        DateTimeOffset StoredAt);
}
