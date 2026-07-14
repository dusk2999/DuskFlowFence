using System.Collections.ObjectModel;
using System.Globalization;
using System.Net;

namespace DuskFlowFence.DnsBroker;

public enum DnsQueryClassification
{
    CampusInternal,
    External,
}

public enum ExternalDnsEgress
{
    Disabled,
    Mobile,
    CampusOverride,
}

public sealed record OutboundBinding(IPAddress SourceAddress, int InterfaceIndex)
{
    public void Validate(string parameterName)
    {
        ArgumentNullException.ThrowIfNull(SourceAddress);
        if (!IpAddressRules.IsUnicast(SourceAddress))
        {
            throw new ArgumentException("A concrete source address is required.", parameterName);
        }

        if (InterfaceIndex <= 0)
        {
            throw new ArgumentOutOfRangeException(parameterName, "A positive interface index is required.");
        }
    }
}

public sealed class CampusDnsRoute
{
    private readonly IPAddress[] _servers;
    private readonly ReadOnlyCollection<IPAddress> _serverView;

    public CampusDnsRoute(IEnumerable<IPAddress> servers, OutboundBinding binding)
    {
        ArgumentNullException.ThrowIfNull(servers);
        Binding = binding ?? throw new ArgumentNullException(nameof(binding));
        Binding.Validate(nameof(binding));

        _servers = servers.Distinct().ToArray();
        if (_servers.Length == 0)
        {
            throw new ArgumentException("At least one campus DNS server is required.", nameof(servers));
        }

        if (_servers.Any(static address => !IpAddressRules.IsUnicast(address)))
        {
            throw new ArgumentException("Campus DNS servers must be concrete unicast addresses.", nameof(servers));
        }

        if (_servers.All(address => address.AddressFamily != Binding.SourceAddress.AddressFamily))
        {
            throw new ArgumentException(
                "At least one campus DNS server must use the binding address family.",
                nameof(servers));
        }

        _serverView = Array.AsReadOnly(_servers);
    }

    public OutboundBinding Binding { get; }

    public IReadOnlyList<IPAddress> Servers => _serverView;
}

public sealed class DohEndpoint
{
    private readonly IPAddress[] _bootstrapAddresses;
    private readonly ReadOnlyCollection<IPAddress> _bootstrapAddressView;

    public DohEndpoint(
        Uri uri,
        IEnumerable<IPAddress> bootstrapAddresses,
        string tlsHostName,
        TimeSpan timeout,
        bool cacheEnabled = true)
    {
        Uri = uri ?? throw new ArgumentNullException(nameof(uri));
        if (!Uri.IsAbsoluteUri || !string.Equals(Uri.Scheme, System.Uri.UriSchemeHttps, StringComparison.Ordinal))
        {
            throw new ArgumentException("DoH URI must be an absolute HTTPS URI.", nameof(uri));
        }

        if (Uri.AbsoluteUri.Length > 2048)
        {
            throw new ArgumentException("DoH URI exceeds 2048 characters.", nameof(uri));
        }

        if (!string.IsNullOrEmpty(Uri.UserInfo) || !string.IsNullOrEmpty(Uri.Fragment))
        {
            throw new ArgumentException("DoH URI must not contain user information or a fragment.", nameof(uri));
        }

        TlsHostName = DomainName.Normalize(tlsHostName);
        if (System.Uri.CheckHostName(TlsHostName) != UriHostNameType.Dns)
        {
            throw new ArgumentException("A valid DNS TLS host name is required.", nameof(tlsHostName));
        }

        ArgumentNullException.ThrowIfNull(bootstrapAddresses);
        _bootstrapAddresses = bootstrapAddresses.Distinct().ToArray();
        if (_bootstrapAddresses.Length == 0)
        {
            throw new ArgumentException(
                "At least one bootstrap address is required; system DNS bootstrap is forbidden.",
                nameof(bootstrapAddresses));
        }

        if (_bootstrapAddresses.Any(static address => !IpAddressRules.IsUnicast(address)))
        {
            throw new ArgumentException("Bootstrap addresses must be concrete unicast addresses.", nameof(bootstrapAddresses));
        }

        _bootstrapAddressView = Array.AsReadOnly(_bootstrapAddresses);

        if (timeout < TimeSpan.FromMilliseconds(100) || timeout > TimeSpan.FromSeconds(30))
        {
            throw new ArgumentOutOfRangeException(nameof(timeout), "DoH timeout must be between 100 ms and 30 seconds.");
        }

        Timeout = timeout;
        CacheEnabled = cacheEnabled;
    }

    public Uri Uri { get; }

    public string TlsHostName { get; }

    public TimeSpan Timeout { get; }

    public bool CacheEnabled { get; }

    public IReadOnlyList<IPAddress> BootstrapAddresses => _bootstrapAddressView;
}

public sealed class ExternalDnsRoute
{
    private ExternalDnsRoute(ExternalDnsEgress egress, DohEndpoint? endpoint, OutboundBinding? binding)
    {
        Egress = egress;
        Endpoint = endpoint;
        Binding = binding;
    }

    public ExternalDnsEgress Egress { get; }

    public DohEndpoint? Endpoint { get; }

    public OutboundBinding? Binding { get; }

    public bool IsEnabled => Egress is ExternalDnsEgress.Mobile or ExternalDnsEgress.CampusOverride;

    public static ExternalDnsRoute Disabled { get; } = new(ExternalDnsEgress.Disabled, null, null);

    public static ExternalDnsRoute Create(
        ExternalDnsEgress egress,
        DohEndpoint endpoint,
        OutboundBinding binding)
    {
        if (egress is not ExternalDnsEgress.Mobile and not ExternalDnsEgress.CampusOverride)
        {
            throw new ArgumentException("External DNS egress must be Mobile or CampusOverride.", nameof(egress));
        }

        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(binding);
        binding.Validate(nameof(binding));

        if (!endpoint.BootstrapAddresses.Any(address =>
                address.AddressFamily == binding.SourceAddress.AddressFamily))
        {
            throw new ArgumentException(
                "A bootstrap address matching the bound source address family is required.",
                nameof(endpoint));
        }

        return new ExternalDnsRoute(egress, endpoint, binding);
    }
}

public sealed class DnsPolicySnapshot
{
    private readonly string[] _exactInternalDomains;
    private readonly string[] _campusDhcpSuffixes;
    private readonly string[] _userInternalSuffixes;

    public DnsPolicySnapshot(
        long generation,
        IEnumerable<string>? exactInternalDomains,
        IEnumerable<string>? campusDhcpSuffixes,
        IEnumerable<string>? userInternalSuffixes,
        CampusDnsRoute? campusRoute,
        ExternalDnsRoute externalRoute,
        TimeSpan queryTimeout,
        TimeSpan maximumCacheTtl)
    {
        if (generation <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(generation), "Policy generation must be positive.");
        }

        if (queryTimeout < TimeSpan.FromMilliseconds(100) || queryTimeout > TimeSpan.FromSeconds(30))
        {
            throw new ArgumentOutOfRangeException(nameof(queryTimeout), "Query timeout must be between 100 ms and 30 seconds.");
        }

        if (maximumCacheTtl < TimeSpan.Zero || maximumCacheTtl > TimeSpan.FromHours(24))
        {
            throw new ArgumentOutOfRangeException(nameof(maximumCacheTtl), "Maximum cache TTL must be between zero and 24 hours.");
        }

        Generation = generation;
        _exactInternalDomains = NormalizeSet(exactInternalDomains);
        _campusDhcpSuffixes = NormalizeSet(campusDhcpSuffixes);
        _userInternalSuffixes = NormalizeSet(userInternalSuffixes);
        CampusRoute = campusRoute;
        ExternalRoute = externalRoute ?? throw new ArgumentNullException(nameof(externalRoute));
        ValidateEgressSeparation();
        QueryTimeout = queryTimeout;
        MaximumCacheTtl = maximumCacheTtl;
    }

    public long Generation { get; }

    public CampusDnsRoute? CampusRoute { get; }

    public ExternalDnsRoute ExternalRoute { get; }

    public TimeSpan QueryTimeout { get; }

    public TimeSpan MaximumCacheTtl { get; }

    public DnsQueryClassification Classify(string domainName)
    {
        var normalized = DomainName.Normalize(domainName);
        if (Array.BinarySearch(_exactInternalDomains, normalized, StringComparer.Ordinal) >= 0)
        {
            return DnsQueryClassification.CampusInternal;
        }

        return MatchesAnySuffix(normalized, _campusDhcpSuffixes) ||
               MatchesAnySuffix(normalized, _userInternalSuffixes)
            ? DnsQueryClassification.CampusInternal
            : DnsQueryClassification.External;
    }

    private static string[] NormalizeSet(IEnumerable<string>? names)
    {
        return (names ?? [])
            .Select(DomainName.Normalize)
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)
            .ToArray();
    }

    private void ValidateEgressSeparation()
    {
        if (CampusRoute is null || !ExternalRoute.IsEnabled)
        {
            return;
        }

        var externalBinding = ExternalRoute.Binding!;
        if (ExternalRoute.Egress == ExternalDnsEgress.Mobile &&
            externalBinding.InterfaceIndex == CampusRoute.Binding.InterfaceIndex)
        {
            throw new ArgumentException(
                "Mobile DoH cannot use the configured campus interface index.",
                nameof(ExternalRoute));
        }

        if (ExternalRoute.Egress == ExternalDnsEgress.CampusOverride &&
            externalBinding.InterfaceIndex != CampusRoute.Binding.InterfaceIndex)
        {
            throw new ArgumentException(
                "Campus override DoH must use the configured campus interface index.",
                nameof(ExternalRoute));
        }
    }

    private static bool MatchesAnySuffix(string name, IEnumerable<string> suffixes)
    {
        foreach (var suffix in suffixes)
        {
            if (string.Equals(name, suffix, StringComparison.Ordinal) ||
                (name.Length > suffix.Length &&
                 name.EndsWith(suffix, StringComparison.Ordinal) &&
                 name[name.Length - suffix.Length - 1] == '.'))
            {
                return true;
            }
        }

        return false;
    }
}

internal static class DomainName
{
    public static string Normalize(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        var trimmed = value.Trim().TrimEnd('.');
        if (trimmed.Length == 0 || trimmed.Length > 253)
        {
            throw new ArgumentException("DNS name length is invalid.", nameof(value));
        }

        var idn = new IdnMapping { UseStd3AsciiRules = true };
        var labels = trimmed.Split('.');
        if (labels.Any(static label => label.Length == 0))
        {
            throw new ArgumentException("DNS names cannot contain empty labels.", nameof(value));
        }

        for (var index = 0; index < labels.Length; index++)
        {
            var label = labels[index];
            if (label.All(static character => character <= 0x7f))
            {
                if (label.Any(static character =>
                        !char.IsAsciiLetterOrDigit(character) && character is not '-' and not '_'))
                {
                    throw new ArgumentException("A DNS label contains a disallowed character.", nameof(value));
                }

                labels[index] = label.ToLowerInvariant();
            }
            else
            {
                labels[index] = idn.GetAscii(label).ToLowerInvariant();
            }

            if (labels[index].Length > 63)
            {
                throw new ArgumentException("A DNS label exceeds 63 octets.", nameof(value));
            }
        }

        return string.Join('.', labels);
    }
}

internal static class IpAddressRules
{
    public static bool IsUnicast(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.Equals(IPAddress.Any) ||
            address.Equals(IPAddress.IPv6Any) ||
            address.Equals(IPAddress.Broadcast) ||
            address.IsIPv6Multicast)
        {
            return false;
        }

        return address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
               address.GetAddressBytes()[0] is < 224;
    }
}
