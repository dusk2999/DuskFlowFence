using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DuskFlowFence.DnsBroker;

public sealed class SessionConfigurationException : Exception
{
    public SessionConfigurationException(string message)
        : base(message)
    {
    }

    public SessionConfigurationException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

public sealed record DnsBrokerRuntimeConfiguration(
    DnsBrokerServerOptions ServerOptions,
    DnsPolicySnapshot Policy,
    int MaximumConcurrentQueries,
    int MaximumCacheEntries);

public static class SessionConfigurationLoader
{
    private const long MaximumConfigurationLength = 1024 * 1024;
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
        MaxDepth = 32,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    public static async ValueTask<DnsBrokerRuntimeConfiguration> LoadAsync(
        string path,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var fullPath = Path.GetFullPath(path);

        try
        {
            var fileInfo = new FileInfo(fullPath);
            if (!fileInfo.Exists)
            {
                throw new SessionConfigurationException("DNS Broker session configuration does not exist.");
            }

            if ((fileInfo.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new SessionConfigurationException("DNS Broker session configuration cannot be a reparse point.");
            }

            await using var stream = new FileStream(
                fullPath,
                new FileStreamOptions
                {
                    Mode = FileMode.Open,
                    Access = FileAccess.Read,
                    Share = FileShare.Read,
                    Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
                    BufferSize = 16 * 1024,
                });
            if (stream.Length is <= 0 or > MaximumConfigurationLength)
            {
                throw new SessionConfigurationException("DNS Broker session configuration size is invalid.");
            }

            VerifyRestrictedAcl(fileInfo);
            var document = await JsonSerializer.DeserializeAsync<SessionConfigurationDocument>(
                    stream,
                    SerializerOptions,
                    cancellationToken)
                .ConfigureAwait(false);
            return (document ?? throw new SessionConfigurationException("DNS Broker session configuration is empty."))
                .ToRuntimeConfiguration();
        }
        catch (SessionConfigurationException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is IOException or
                UnauthorizedAccessException or
                JsonException or
                ArgumentException or
                FormatException or
                InvalidOperationException or
                NotSupportedException or
                System.Security.SecurityException)
        {
            throw new SessionConfigurationException(
                "DNS Broker session configuration could not be read or validated.",
                exception);
        }
    }

    private static void VerifyRestrictedAcl(FileInfo fileInfo)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new SessionConfigurationException("DNS Broker requires Windows ACL validation.");
        }

        var currentUser = WindowsIdentity.GetCurrent().User ??
            throw new SessionConfigurationException("The DNS Broker process identity has no user SID.");
        var localSystem = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var security = FileSystemAclExtensions.GetAccessControl(fileInfo, AccessControlSections.Access);
        var rules = security.GetAccessRules(
            includeExplicit: true,
            includeInherited: true,
            targetType: typeof(SecurityIdentifier));
        const FileSystemRights readableRights =
            FileSystemRights.ReadData |
            FileSystemRights.Read |
            FileSystemRights.ReadAndExecute |
            FileSystemRights.FullControl;
        var currentUserAllowed = false;
        var localSystemAllowed = false;

        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.AccessControlType != AccessControlType.Allow)
            {
                continue;
            }

            if (rule.IdentityReference is not SecurityIdentifier sid ||
                (!sid.Equals(currentUser) && !sid.Equals(localSystem)))
            {
                throw new SessionConfigurationException(
                    "DNS Broker session configuration grants access to an unexpected identity.");
            }

            if ((rule.FileSystemRights & readableRights) != 0)
            {
                currentUserAllowed |= sid.Equals(currentUser);
                localSystemAllowed |= sid.Equals(localSystem);
            }
        }

        if (!currentUserAllowed || (!currentUser.Equals(localSystem) && !localSystemAllowed))
        {
            throw new SessionConfigurationException(
                "DNS Broker session configuration must grant read access only to this process identity and LocalSystem.");
        }
    }
}

public sealed class SessionConfigurationDocument
{
    [JsonRequired]
    public int SchemaVersion { get; init; }

    [JsonRequired]
    public required ListenerConfigurationDocument Listen { get; init; }

    [JsonRequired]
    public required PolicyConfigurationDocument Policy { get; init; }

    public int MaximumConcurrentQueries { get; init; } = 256;

    public int MaximumConcurrentConnections { get; init; } = 256;

    public int MaximumCacheEntries { get; init; } = 4096;

    public DnsBrokerRuntimeConfiguration ToRuntimeConfiguration()
    {
        if (Listen is null || Policy is null)
        {
            throw new SessionConfigurationException("Listen and Policy configuration objects are required.");
        }

        if (SchemaVersion != 1)
        {
            throw new SessionConfigurationException("Unsupported DNS Broker session configuration schema.");
        }

        if (MaximumConcurrentQueries is < 1 or > 4096)
        {
            throw new SessionConfigurationException("MaximumConcurrentQueries must be between 1 and 4096.");
        }

        if (MaximumCacheEntries is < 1 or > 65_536)
        {
            throw new SessionConfigurationException("MaximumCacheEntries must be between 1 and 65536.");
        }

        var listenIpv4 = ParseAddress(Listen.Ipv4Address, AddressFamily.InterNetwork, nameof(Listen.Ipv4Address));
        var listenIpv6 = ParseAddress(Listen.Ipv6Address, AddressFamily.InterNetworkV6, nameof(Listen.Ipv6Address));
        var serverOptions = new DnsBrokerServerOptions(
            listenIpv4,
            listenIpv6,
            Listen.Port,
            Listen.MaximumQueryLength,
            MaximumConcurrentConnections,
            TimeSpan.FromMilliseconds(Listen.TcpClientIdleTimeoutMilliseconds));
        return new DnsBrokerRuntimeConfiguration(
            serverOptions,
            Policy.ToPolicySnapshot(),
            MaximumConcurrentQueries,
            MaximumCacheEntries);
    }

    internal static IPAddress ParseAddress(string value, AddressFamily family, string propertyName)
    {
        if (!IPAddress.TryParse(value, out var address) || address.AddressFamily != family)
        {
            throw new SessionConfigurationException($"{propertyName} is not a valid {family} address.");
        }

        return address;
    }
}

public sealed class ListenerConfigurationDocument
{
    public string Ipv4Address { get; init; } = "127.0.0.1";

    public string Ipv6Address { get; init; } = "::1";

    public int Port { get; init; } = 53;

    public int MaximumQueryLength { get; init; } = 4096;

    public int TcpClientIdleTimeoutMilliseconds { get; init; } = 30_000;
}

public sealed class PolicyConfigurationDocument
{
    [JsonRequired]
    public long Generation { get; init; }

    public string[] ExactInternalDomains { get; init; } = [];

    public string[] CampusDhcpSuffixes { get; init; } = [];

    public string[] UserInternalSuffixes { get; init; } = [];

    public int QueryTimeoutMilliseconds { get; init; } = 3000;

    public int MaximumCacheTtlSeconds { get; init; } = 300;

    public CampusDnsConfigurationDocument? CampusDns { get; init; }

    [JsonRequired]
    public required ExternalDnsConfigurationDocument ExternalDns { get; init; }

    public DnsPolicySnapshot ToPolicySnapshot()
    {
        if (ExternalDns is null)
        {
            throw new SessionConfigurationException("ExternalDns configuration is required.");
        }

        return new DnsPolicySnapshot(
            Generation,
            ExactInternalDomains,
            CampusDhcpSuffixes,
            UserInternalSuffixes,
            CampusDns?.ToRoute(),
            ExternalDns.ToRoute(),
            TimeSpan.FromMilliseconds(QueryTimeoutMilliseconds),
            TimeSpan.FromSeconds(MaximumCacheTtlSeconds));
    }
}

public sealed class CampusDnsConfigurationDocument
{
    [JsonRequired]
    public required string[] Servers { get; init; }

    [JsonRequired]
    public required string SourceAddress { get; init; }

    [JsonRequired]
    public int InterfaceIndex { get; init; }

    public CampusDnsRoute ToRoute()
    {
        if (Servers is null ||
            Servers.Length == 0 ||
            !Servers.All(static value => IPAddress.TryParse(value, out _)))
        {
            throw new SessionConfigurationException("Campus DNS servers must contain valid IP addresses.");
        }

        if (!IPAddress.TryParse(SourceAddress, out var sourceAddress))
        {
            throw new SessionConfigurationException("Campus DNS source address is invalid.");
        }

        return new CampusDnsRoute(
            Servers.Select(IPAddress.Parse),
            new OutboundBinding(sourceAddress, InterfaceIndex));
    }
}

public sealed class ExternalDnsConfigurationDocument
{
    [JsonRequired]
    public required string Egress { get; init; }

    public DohConfigurationDocument? Doh { get; init; }

    public string? SourceAddress { get; init; }

    public int? InterfaceIndex { get; init; }

    public ExternalDnsRoute ToRoute()
    {
        if (!Enum.TryParse<ExternalDnsEgress>(Egress, ignoreCase: true, out var egress) ||
            !Enum.IsDefined(egress) ||
            Egress.All(char.IsDigit))
        {
            throw new SessionConfigurationException("External DNS egress is invalid.");
        }

        if (egress == ExternalDnsEgress.Disabled)
        {
            if (Doh is not null || SourceAddress is not null || InterfaceIndex is not null)
            {
                throw new SessionConfigurationException(
                    "Disabled external DNS must not carry an endpoint or binding.");
            }

            return ExternalDnsRoute.Disabled;
        }

        if (Doh is null ||
            !IPAddress.TryParse(SourceAddress, out var sourceAddress) ||
            InterfaceIndex is null)
        {
            throw new SessionConfigurationException(
                "Enabled external DNS requires DoH, a source address and an interface index.");
        }

        return ExternalDnsRoute.Create(
            egress,
            Doh.ToEndpoint(),
            new OutboundBinding(sourceAddress, InterfaceIndex.Value));
    }
}

public sealed class DohConfigurationDocument
{
    [JsonRequired]
    public required string Uri { get; init; }

    [JsonRequired]
    public required string[] BootstrapAddresses { get; init; }

    [JsonRequired]
    public required string TlsHostName { get; init; }

    public bool CertificateValidationRequired { get; init; } = true;

    public int TimeoutMilliseconds { get; init; } = 3000;

    public bool CacheEnabled { get; init; } = true;

    public DohEndpoint ToEndpoint()
    {
        if (!CertificateValidationRequired)
        {
            throw new SessionConfigurationException("DoH certificate validation cannot be disabled.");
        }

        if (BootstrapAddresses is null ||
            !System.Uri.TryCreate(Uri, UriKind.Absolute, out var uri) ||
            BootstrapAddresses.Length == 0 ||
            !BootstrapAddresses.All(static value => IPAddress.TryParse(value, out _)))
        {
            throw new SessionConfigurationException("DoH URI or bootstrap addresses are invalid.");
        }

        return new DohEndpoint(
            uri,
            BootstrapAddresses.Select(IPAddress.Parse),
            TlsHostName,
            TimeSpan.FromMilliseconds(TimeoutMilliseconds),
            CacheEnabled);
    }
}
