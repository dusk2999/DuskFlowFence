using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using DuskFlowFence.Network.Abstractions.Routing;

namespace DuskFlowFence.DirectRelay;

public sealed record OutboundBinding
{
    public OutboundBinding(int? interfaceIndex, IPAddress? sourceAddress)
    {
        if (interfaceIndex is <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(interfaceIndex));
        }

        if (interfaceIndex is null && sourceAddress is null)
        {
            throw new ArgumentException(
                "An interface index or source address is required; unbound fallback is forbidden.");
        }

        if (sourceAddress is not null
            && sourceAddress.AddressFamily is not (
                System.Net.Sockets.AddressFamily.InterNetwork or
                System.Net.Sockets.AddressFamily.InterNetworkV6))
        {
            throw new ArgumentException("The source address must be IPv4 or IPv6.", nameof(sourceAddress));
        }

        InterfaceIndex = interfaceIndex;
        SourceAddress = sourceAddress;
    }

    public int? InterfaceIndex { get; }

    public IPAddress? SourceAddress { get; }

    public AddressFamily? SourceAddressFamily => SourceAddress?.AddressFamily;
}

public sealed record RelayIpv4Prefix
{
    public RelayIpv4Prefix(IPAddress networkAddress, int prefixLength)
    {
        ArgumentNullException.ThrowIfNull(networkAddress);
        if (networkAddress.AddressFamily != AddressFamily.InterNetwork
            || prefixLength is < 0 or > 32)
        {
            throw new ArgumentException("A Relay IPv4 prefix must be a valid IPv4 CIDR.");
        }

        var bytes = networkAddress.GetAddressBytes();
        var remaining = prefixLength;
        for (var index = 0; index < bytes.Length; index++)
        {
            var bits = Math.Clamp(remaining, 0, 8);
            var mask = bits == 0 ? (byte)0 : (byte)(0xff << (8 - bits));
            bytes[index] &= mask;
            remaining -= bits;
        }

        NetworkAddress = new IPAddress(bytes);
        PrefixLength = prefixLength;
    }

    public IPAddress NetworkAddress { get; }

    public int PrefixLength { get; }

    public bool Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        var expected = NetworkAddress.GetAddressBytes();
        var actual = address.GetAddressBytes();
        var wholeBytes = PrefixLength / 8;
        var remainingBits = PrefixLength % 8;
        if (!expected.AsSpan(0, wholeBytes).SequenceEqual(actual.AsSpan(0, wholeBytes)))
        {
            return false;
        }

        if (remainingBits == 0)
        {
            return true;
        }

        var mask = (byte)(0xff << (8 - remainingBits));
        return (expected[wholeBytes] & mask) == (actual[wholeBytes] & mask);
    }

    public static RelayIpv4Prefix Parse(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        var parts = value.Split('/', StringSplitOptions.TrimEntries);
        if (parts.Length != 2
            || !IPAddress.TryParse(parts[0], out var address)
            || address.AddressFamily != AddressFamily.InterNetwork
            || !int.TryParse(
                parts[1],
                System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture,
                out var prefixLength))
        {
            throw new ArgumentException("The Relay IPv4 prefix is invalid.", nameof(value));
        }

        return new RelayIpv4Prefix(address, prefixLength);
    }

    public override string ToString() => $"{NetworkAddress}/{PrefixLength}";
}

public sealed class RelayPolicySnapshot : IEquatable<RelayPolicySnapshot>
{
    private readonly RelayIpv4Prefix[] _campusInternalIpv4Prefixes;

    public RelayPolicySnapshot(
        long generation,
        bool enabled,
        OutboundBinding? ipv4Binding,
        OutboundBinding? ipv6Binding,
        OutboundBinding? campusInternalIpv4Binding = null,
        IEnumerable<RelayIpv4Prefix>? campusInternalIpv4Prefixes = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(generation);

        if (ipv4Binding?.SourceAddressFamily == AddressFamily.InterNetworkV6)
        {
            throw new ArgumentException("The IPv4 binding has an IPv6 source address.", nameof(ipv4Binding));
        }

        if (ipv6Binding?.SourceAddressFamily == AddressFamily.InterNetwork)
        {
            throw new ArgumentException("The IPv6 binding has an IPv4 source address.", nameof(ipv6Binding));
        }

        if (enabled && ipv4Binding is null && ipv6Binding is null)
        {
            throw new ArgumentException("An enabled relay policy requires at least one bound address family.");
        }

        if (!enabled && (ipv4Binding is not null || ipv6Binding is not null))
        {
            throw new ArgumentException("A disabled relay policy must not retain outbound bindings.");
        }

        var internalPrefixes = (campusInternalIpv4Prefixes ?? [])
            .Distinct()
            .OrderByDescending(static prefix => prefix.PrefixLength)
            .ThenBy(static prefix => prefix.NetworkAddress.ToString(), StringComparer.Ordinal)
            .ToArray();
        if (!enabled && (campusInternalIpv4Binding is not null || internalPrefixes.Length != 0))
        {
            throw new ArgumentException(
                "A disabled relay policy must not retain campus-internal routing state.");
        }

        if (enabled && internalPrefixes.Length > 0 && campusInternalIpv4Binding is null)
        {
            throw new ArgumentException(
                "Campus-internal IPv4 prefixes require an explicit campus binding.");
        }

        if (campusInternalIpv4Binding?.SourceAddressFamily == AddressFamily.InterNetworkV6)
        {
            throw new ArgumentException(
                "The campus-internal IPv4 binding has an IPv6 source address.",
                nameof(campusInternalIpv4Binding));
        }

        Generation = generation;
        Enabled = enabled;
        IPv4Binding = ipv4Binding;
        IPv6Binding = ipv6Binding;
        CampusInternalIpv4Binding = campusInternalIpv4Binding;
        _campusInternalIpv4Prefixes = internalPrefixes;
    }

    public long Generation { get; }

    public bool Enabled { get; }

    public OutboundBinding? IPv4Binding { get; }

    public OutboundBinding? IPv6Binding { get; }

    public OutboundBinding? CampusInternalIpv4Binding { get; }

    public IReadOnlyList<RelayIpv4Prefix> CampusInternalIpv4Prefixes =>
        _campusInternalIpv4Prefixes;

    public OutboundBinding? GetBinding(
        AddressFamily addressFamily,
        IPAddress? destinationAddress = null) => addressFamily switch
        {
            AddressFamily.InterNetwork when destinationAddress is not null
                && CampusInternalIpv4Binding is not null
                && _campusInternalIpv4Prefixes.Any(prefix => prefix.Contains(destinationAddress)) =>
                    CampusInternalIpv4Binding,
            AddressFamily.InterNetwork => IPv4Binding,
            AddressFamily.InterNetworkV6 => IPv6Binding,
            _ => null,
        };

    public bool Equals(RelayPolicySnapshot? other)
    {
        return other is not null
            && Generation == other.Generation
            && Enabled == other.Enabled
            && Equals(IPv4Binding, other.IPv4Binding)
            && Equals(IPv6Binding, other.IPv6Binding)
            && Equals(CampusInternalIpv4Binding, other.CampusInternalIpv4Binding)
            && _campusInternalIpv4Prefixes.SequenceEqual(
                other._campusInternalIpv4Prefixes);
    }

    public override bool Equals(object? obj) =>
        obj is RelayPolicySnapshot other && Equals(other);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Generation);
        hash.Add(Enabled);
        hash.Add(IPv4Binding);
        hash.Add(IPv6Binding);
        hash.Add(CampusInternalIpv4Binding);
        foreach (var prefix in _campusInternalIpv4Prefixes)
        {
            hash.Add(prefix);
        }

        return hash.ToHashCode();
    }

    public static bool operator ==(RelayPolicySnapshot? left, RelayPolicySnapshot? right) =>
        ReferenceEquals(left, right) || (left?.Equals(right) ?? false);

    public static bool operator !=(RelayPolicySnapshot? left, RelayPolicySnapshot? right) =>
        !(left == right);

    public static RelayPolicySnapshot Disabled(long generation) =>
        new(generation, false, null, null);
}

public interface IRelayPolicyProvider
{
    RelayPolicyLease? Acquire();
}

public sealed class RelayPolicyLease : IDisposable
{
    private Action? _release;

    internal RelayPolicyLease(
        RelayPolicySnapshot snapshot,
        Action release,
        CancellationToken revocation)
    {
        Snapshot = snapshot;
        Revocation = revocation;
        _release = release;
    }

    public RelayPolicySnapshot Snapshot { get; }

    public CancellationToken Revocation { get; }

    public void Dispose() => Interlocked.Exchange(ref _release, null)?.Invoke();
}

/// <summary>
/// Owns versioned relay policy epochs. Every accepted update revokes the old epoch before
/// the update returns, so established TCP and UDP sessions cannot continue on a stale egress.
/// </summary>
public sealed class RelayPolicyManager : IRelayPolicyProvider, IDisposable
{
    private readonly object _sync = new();
    private PolicyEpoch _current;
    private RelayPolicySnapshot _lastAccepted;
    private bool _suspended;
    private bool _disposed;

    public RelayPolicyManager(RelayPolicySnapshot initialPolicy)
    {
        ArgumentNullException.ThrowIfNull(initialPolicy);
        _lastAccepted = initialPolicy;
        _current = new PolicyEpoch(initialPolicy);
    }

    public long CurrentGeneration
    {
        get
        {
            lock (_sync)
            {
                return _lastAccepted.Generation;
            }
        }
    }

    public bool IsSuspended
    {
        get
        {
            lock (_sync)
            {
                return _suspended;
            }
        }
    }

    public bool MatchesLastAccepted(RelayPolicySnapshot policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return policy == _lastAccepted;
        }
    }

    public RelayPolicyLease? Acquire()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return !_current.Snapshot.Enabled ? null : _current.Acquire();
        }
    }

    public bool TryApply(RelayPolicySnapshot policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        PolicyEpoch? retired = null;
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (policy.Generation < _lastAccepted.Generation)
            {
                return false;
            }

            if (policy.Generation == _lastAccepted.Generation)
            {
                if (!_suspended || policy != _lastAccepted)
                {
                    return false;
                }
            }
            else
            {
                _lastAccepted = policy;
            }

            retired = _current;
            _current = new PolicyEpoch(policy);
            _suspended = false;
        }

        retired.Retire();
        return true;
    }

    public void Suspend()
    {
        PolicyEpoch? retired = null;
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_suspended)
            {
                return;
            }

            retired = _current;
            _current = new PolicyEpoch(RelayPolicySnapshot.Disabled(_lastAccepted.Generation));
            _suspended = true;
        }

        retired.Retire();
    }

    public void Dispose()
    {
        PolicyEpoch? retired = null;
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            retired = _current;
        }

        retired.Retire();
    }

    private sealed class PolicyEpoch : IDisposable
    {
        private readonly object _sync = new();
        private readonly CancellationTokenSource _revocation = new();
        private int _leases;
        private bool _retired;
        private bool _disposed;

        public PolicyEpoch(RelayPolicySnapshot snapshot)
        {
            Snapshot = snapshot;
        }

        public RelayPolicySnapshot Snapshot { get; }

        public RelayPolicyLease Acquire()
        {
            lock (_sync)
            {
                if (_retired)
                {
                    throw new InvalidOperationException("A retired relay policy epoch cannot issue a lease.");
                }

                _leases++;
                return new RelayPolicyLease(Snapshot, Release, _revocation.Token);
            }
        }

        public void Retire()
        {
            var dispose = false;
            lock (_sync)
            {
                if (_retired)
                {
                    return;
                }

                _retired = true;
                try
                {
                    _revocation.Cancel();
                }
                catch (AggregateException)
                {
                    // All callbacks have already been invoked. A consumer callback must not
                    // prevent this security-critical epoch from being retired.
                }
                dispose = _leases == 0;
                _disposed = dispose;
            }

            if (dispose)
            {
                _revocation.Dispose();
            }
        }

        private void Release()
        {
            var dispose = false;
            lock (_sync)
            {
                _leases--;
                if (_leases < 0)
                {
                    throw new InvalidOperationException("Relay policy lease reference count underflow.");
                }

                dispose = _retired && _leases == 0 && !_disposed;
                _disposed |= dispose;
            }

            if (dispose)
            {
                _revocation.Dispose();
            }
        }

        public void Dispose() => Retire();
    }
}

public interface IOutboundConnector
{
    ValueTask<Socket> ConnectAsync(
        SocksDestination destination,
        RelayPolicySnapshot policy,
        CancellationToken cancellationToken);
}

public interface IOutboundDatagramConnector
{
    ValueTask<Socket> ConnectDatagramAsync(
        SocksDestination destination,
        RelayPolicySnapshot policy,
        CancellationToken cancellationToken);
}

/// <summary>
/// Host resolution injected into Direct Relay. Product code supplies the loopback DNS Broker
/// implementation; Direct Relay never invokes <see cref="Dns"/> or the Windows resolver.
/// </summary>
public interface IHostResolver
{
    ValueTask<IReadOnlyList<IPAddress>> ResolveAsync(string host, CancellationToken cancellationToken);
}

public interface IOutboundBindingVerifier
{
    void Verify(Socket socket, OutboundBinding binding);
}

public sealed class SystemOutboundBindingVerifier : IOutboundBindingVerifier
{
    public void Verify(Socket socket, OutboundBinding binding)
    {
        ArgumentNullException.ThrowIfNull(socket);
        ArgumentNullException.ThrowIfNull(binding);

        try
        {
            VerifyCore(socket, binding);
        }
        catch (NetworkInformationException exception)
        {
            throw new OutboundBindingException(
                "The outbound interface inventory could not be verified.",
                exception);
        }
    }

    private static void VerifyCore(Socket socket, OutboundBinding binding)
    {

        if (socket.LocalEndPoint is not IPEndPoint localEndPoint
            || localEndPoint.Port == 0
            || localEndPoint.Address.Equals(IPAddress.Any)
            || localEndPoint.Address.Equals(IPAddress.IPv6Any))
        {
            throw new OutboundBindingException("The outbound socket has no concrete local endpoint.");
        }

        if (binding.SourceAddress is not null
            && !AddressesEqual(binding.SourceAddress, localEndPoint.Address))
        {
            throw new OutboundBindingException("The outbound socket used an unexpected source address.");
        }

        if (binding.InterfaceIndex is int expectedIndex
            && !AddressBelongsToInterface(localEndPoint.Address, expectedIndex))
        {
            throw new OutboundBindingException("The outbound socket used an unexpected interface.");
        }
    }

    private static bool AddressBelongsToInterface(IPAddress address, int expectedIndex)
    {
        foreach (var networkInterface in NetworkInterface.GetAllNetworkInterfaces())
        {
            var properties = networkInterface.GetIPProperties();
            var index = address.AddressFamily == AddressFamily.InterNetwork
                ? properties.GetIPv4Properties()?.Index
                : properties.GetIPv6Properties()?.Index;
            if (index != expectedIndex)
            {
                continue;
            }

            if (properties.UnicastAddresses.Any(unicast => AddressesEqual(unicast.Address, address)))
            {
                return true;
            }
        }

        return false;
    }

    private static bool AddressesEqual(IPAddress expected, IPAddress actual)
    {
        if (expected.IsIPv4MappedToIPv6)
        {
            expected = expected.MapToIPv4();
        }

        if (actual.IsIPv4MappedToIPv6)
        {
            actual = actual.MapToIPv4();
        }

        if (!expected.GetAddressBytes().AsSpan().SequenceEqual(actual.GetAddressBytes()))
        {
            return false;
        }

        return expected.AddressFamily != AddressFamily.InterNetworkV6
            || expected.ScopeId == 0
            || expected.ScopeId == actual.ScopeId;
    }
}

/// <summary>
/// Product verifier that combines the socket's actual local endpoint with a GetBestRoute2-backed
/// route proof. Both checks must agree with the configured mobile interface.
/// </summary>
public sealed class RouteAwareOutboundBindingVerifier : IOutboundBindingVerifier
{
    private readonly SystemOutboundBindingVerifier _localEndpointVerifier = new();
    private readonly RouteExitVerifier _routeExitVerifier;

    public RouteAwareOutboundBindingVerifier(RouteExitVerifier routeExitVerifier)
    {
        _routeExitVerifier = routeExitVerifier ?? throw new ArgumentNullException(nameof(routeExitVerifier));
    }

    public void Verify(Socket socket, OutboundBinding binding)
    {
        ArgumentNullException.ThrowIfNull(socket);
        ArgumentNullException.ThrowIfNull(binding);
        _localEndpointVerifier.Verify(socket, binding);
        if (binding.InterfaceIndex is null
            || socket.LocalEndPoint is not IPEndPoint localEndPoint
            || socket.RemoteEndPoint is not IPEndPoint remoteEndPoint)
        {
            throw new OutboundBindingException(
                "The outbound route cannot be proven without concrete endpoints and an interface index.");
        }

        var result = _routeExitVerifier.Verify(new PostConnectRouteVerificationRequest(
            ExpectedInterfaceLuid: null,
            binding.InterfaceIndex,
            localEndPoint.Address,
            remoteEndPoint.Address));
        if (!result.Verified)
        {
            throw new OutboundBindingException(
                $"The post-connect route proof failed with {result.Outcome}.");
        }
    }
}

public sealed class OutboundBindingException : Exception
{
    public OutboundBindingException(string message)
        : base(message)
    {
    }

    public OutboundBindingException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

public sealed class OutboundConnectionException : Exception
{
    public OutboundConnectionException(SocketError socketError, Exception innerException)
        : base($"The outbound connection failed with {socketError}.", innerException)
    {
        SocketError = socketError;
    }

    public SocketError SocketError { get; }
}
