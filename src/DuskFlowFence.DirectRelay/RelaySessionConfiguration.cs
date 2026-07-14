using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DuskFlowFence.DirectRelay;

public sealed class RelaySessionConfigurationException : Exception
{
    public RelaySessionConfigurationException(string message)
        : base(message)
    {
    }

    public RelaySessionConfigurationException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

public sealed class RelayRuntimeConfiguration : IDisposable
{
    private bool _disposed;

    internal RelayRuntimeConfiguration(
        IPEndPoint listenEndPoint,
        IPEndPoint dnsBrokerEndPoint,
        TimeSpan dnsQueryTimeout,
        FixedRelayCredentialVerifier credentialVerifier,
        RelayPolicySnapshot policy,
        RelayServerOptions serverOptions,
        TimeSpan policyReloadInterval)
    {
        ListenEndPoint = listenEndPoint;
        DnsBrokerEndPoint = dnsBrokerEndPoint;
        DnsQueryTimeout = dnsQueryTimeout;
        CredentialVerifier = credentialVerifier;
        Policy = policy;
        ServerOptions = serverOptions;
        PolicyReloadInterval = policyReloadInterval;
    }

    public IPEndPoint ListenEndPoint { get; }

    public IPEndPoint DnsBrokerEndPoint { get; }

    public TimeSpan DnsQueryTimeout { get; }

    public FixedRelayCredentialVerifier CredentialVerifier { get; }

    public RelayPolicySnapshot Policy { get; }

    public RelayServerOptions ServerOptions { get; }

    public TimeSpan PolicyReloadInterval { get; }

    public bool HasSameStableSettings(RelayRuntimeConfiguration other)
    {
        ArgumentNullException.ThrowIfNull(other);
        ObjectDisposedException.ThrowIf(_disposed, this);
        return ListenEndPoint.Equals(other.ListenEndPoint)
            && DnsBrokerEndPoint.Equals(other.DnsBrokerEndPoint)
            && DnsQueryTimeout == other.DnsQueryTimeout
            && ServerOptions == other.ServerOptions
            && PolicyReloadInterval == other.PolicyReloadInterval
            && CredentialVerifier.HasSameSecret(other.CredentialVerifier);
    }

    public override string ToString() =>
        $"RelayRuntimeConfiguration {{ ListenEndPoint = {ListenEndPoint}, DnsBrokerEndPoint = {DnsBrokerEndPoint}, "
        + $"PolicyGeneration = {Policy.Generation}, Credential = <redacted> }}";

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        CredentialVerifier.Dispose();
    }
}

public static class RelaySessionConfigurationLoader
{
    private const long MaximumConfigurationLength = 256 * 1024;
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
        MaxDepth = 16,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    public static async ValueTask<RelayRuntimeConfiguration> LoadAsync(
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
                throw new RelaySessionConfigurationException(
                    "Direct Relay session configuration does not exist.");
            }

            if ((fileInfo.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new RelaySessionConfigurationException(
                    "Direct Relay session configuration cannot be a reparse point.");
            }

            VerifyRestrictedAcl(fileInfo);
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
                throw new RelaySessionConfigurationException(
                    "Direct Relay session configuration size is invalid.");
            }

            var document = await JsonSerializer.DeserializeAsync<RelaySessionConfigurationDocument>(
                    stream,
                    SerializerOptions,
                    cancellationToken)
                .ConfigureAwait(false);
            return (document ?? throw new RelaySessionConfigurationException(
                    "Direct Relay session configuration is empty."))
                .ToRuntimeConfiguration();
        }
        catch (RelaySessionConfigurationException)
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
            throw new RelaySessionConfigurationException(
                "Direct Relay session configuration could not be read or validated.",
                exception);
        }
    }

    private static void VerifyRestrictedAcl(FileInfo fileInfo)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new RelaySessionConfigurationException(
                "Direct Relay requires Windows ACL validation.");
        }

        var currentUser = WindowsIdentity.GetCurrent().User
            ?? throw new RelaySessionConfigurationException(
                "The Direct Relay process identity has no user SID.");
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

            if (rule.IdentityReference is not SecurityIdentifier sid
                || (!sid.Equals(currentUser) && !sid.Equals(localSystem)))
            {
                throw new RelaySessionConfigurationException(
                    "Direct Relay session configuration grants access to an unexpected identity.");
            }

            if ((rule.FileSystemRights & readableRights) != 0)
            {
                currentUserAllowed |= sid.Equals(currentUser);
                localSystemAllowed |= sid.Equals(localSystem);
            }
        }

        if (!currentUserAllowed || (!currentUser.Equals(localSystem) && !localSystemAllowed))
        {
            throw new RelaySessionConfigurationException(
                "Direct Relay session configuration must grant read access only to this process identity and LocalSystem.");
        }
    }
}

public sealed class RelaySessionConfigurationDocument
{
    [JsonRequired]
    public int SchemaVersion { get; init; }

    [JsonRequired]
    public required RelayListenerConfigurationDocument Listen { get; init; }

    [JsonRequired]
    public required RelayAuthenticationConfigurationDocument Authentication { get; init; }

    [JsonRequired]
    public required RelayDnsBrokerConfigurationDocument DnsBroker { get; init; }

    [JsonRequired]
    public required RelayPolicyConfigurationDocument Policy { get; init; }

    public RelayLimitsConfigurationDocument Limits { get; init; } = new();

    public int PolicyReloadIntervalMilliseconds { get; init; } = 500;

    public RelayRuntimeConfiguration ToRuntimeConfiguration()
    {
        if (SchemaVersion != 1)
        {
            throw new RelaySessionConfigurationException(
                "Unsupported Direct Relay session configuration schema.");
        }

        if (Listen is null || Authentication is null || DnsBroker is null || Policy is null || Limits is null)
        {
            throw new RelaySessionConfigurationException(
                "Direct Relay session configuration objects are required.");
        }

        if (PolicyReloadIntervalMilliseconds is < 250 or > 60_000)
        {
            throw new RelaySessionConfigurationException(
                "PolicyReloadIntervalMilliseconds must be between 250 and 60000.");
        }

        var listenEndPoint = Listen.ToEndPoint();
        var dnsBrokerEndPoint = DnsBroker.ToEndPoint();
        var policy = Policy.ToSnapshot();
        var limits = Limits.ToOptions();
        var verifier = Authentication.ToVerifier();
        return new RelayRuntimeConfiguration(
            listenEndPoint,
            dnsBrokerEndPoint,
            TimeSpan.FromMilliseconds(DnsBroker.QueryTimeoutMilliseconds),
            verifier,
            policy,
            limits,
            TimeSpan.FromMilliseconds(PolicyReloadIntervalMilliseconds));
    }
}

public sealed class RelayListenerConfigurationDocument
{
    public string Address { get; init; } = "127.0.0.1";

    public int Port { get; init; }

    public IPEndPoint ToEndPoint()
    {
        if (!IPAddress.TryParse(Address, out var address)
            || !IPAddress.IsLoopback(address)
            || Port is < IPEndPoint.MinPort or > IPEndPoint.MaxPort)
        {
            throw new RelaySessionConfigurationException(
                "Direct Relay listener must be a loopback IP endpoint with a valid port.");
        }

        return new IPEndPoint(address, Port);
    }
}

public sealed class RelayAuthenticationConfigurationDocument
{
    [JsonRequired]
    public required string Username { get; init; }

    [JsonRequired]
    public required string Password { get; init; }

    public FixedRelayCredentialVerifier ToVerifier()
    {
        try
        {
            return FixedRelayCredentialVerifier.FromTrustedChannel(Username, Password);
        }
        catch (ArgumentException exception)
        {
            throw new RelaySessionConfigurationException(
                "Direct Relay authentication credentials are invalid.",
                exception);
        }
    }

    public override string ToString() =>
        "RelayAuthenticationConfigurationDocument { Username = <redacted>, Password = <redacted> }";
}

public sealed class RelayDnsBrokerConfigurationDocument
{
    public string Address { get; init; } = "127.0.0.1";

    public int Port { get; init; } = 53;

    public int QueryTimeoutMilliseconds { get; init; } = 3000;

    public IPEndPoint ToEndPoint()
    {
        if (!IPAddress.TryParse(Address, out var address)
            || !IPAddress.IsLoopback(address)
            || Port is <= IPEndPoint.MinPort or > IPEndPoint.MaxPort
            || QueryTimeoutMilliseconds is < 100 or > 60_000)
        {
            throw new RelaySessionConfigurationException(
                "Direct Relay DNS Broker must be a loopback IP endpoint with valid limits.");
        }

        return new IPEndPoint(address, Port);
    }
}

public sealed class RelayPolicyConfigurationDocument
{
    [JsonRequired]
    public long Generation { get; init; }

    [JsonRequired]
    public bool Enabled { get; init; }

    public RelayBindingConfigurationDocument? IPv4 { get; init; }

    public RelayBindingConfigurationDocument? IPv6 { get; init; }

    public RelayBindingConfigurationDocument? CampusInternalIPv4 { get; init; }

    public string[] CampusInternalIPv4Prefixes { get; init; } = [];

    public RelayPolicySnapshot ToSnapshot()
    {
        try
        {
            return new RelayPolicySnapshot(
                Generation,
                Enabled,
                IPv4?.ToBinding(AddressFamily.InterNetwork),
                IPv6?.ToBinding(AddressFamily.InterNetworkV6),
                CampusInternalIPv4?.ToBinding(AddressFamily.InterNetwork),
                (CampusInternalIPv4Prefixes ?? [])
                    .Select(RelayIpv4Prefix.Parse));
        }
        catch (ArgumentException exception)
        {
            throw new RelaySessionConfigurationException("Direct Relay policy is invalid.", exception);
        }
    }
}

public sealed class RelayBindingConfigurationDocument
{
    public int? InterfaceIndex { get; init; }

    public string? SourceAddress { get; init; }

    public OutboundBinding ToBinding(AddressFamily expectedFamily)
    {
        if (InterfaceIndex is null || SourceAddress is null)
        {
            throw new RelaySessionConfigurationException(
                "Production Direct Relay bindings require both interface index and source address.");
        }

        IPAddress? sourceAddress = null;
        if (!IPAddress.TryParse(SourceAddress, out sourceAddress)
                || sourceAddress.AddressFamily != expectedFamily
                || sourceAddress.Equals(IPAddress.Any)
                || sourceAddress.Equals(IPAddress.IPv6Any))
        {
            throw new RelaySessionConfigurationException(
                "Direct Relay binding source address is invalid.");
        }

        try
        {
            return new OutboundBinding(InterfaceIndex.Value, sourceAddress);
        }
        catch (ArgumentException exception)
        {
            throw new RelaySessionConfigurationException("Direct Relay binding is invalid.", exception);
        }
    }
}

public sealed class RelayLimitsConfigurationDocument
{
    public int MaximumConcurrentSessions { get; init; } = 256;

    public int MaximumConcurrentUdpDatagrams { get; init; } = 256;

    public int MaximumUdpDatagramSize { get; init; } = 65_507;

    public int HandshakeTimeoutMilliseconds { get; init; } = 10_000;

    public int SessionIdleTimeoutMilliseconds { get; init; } = 120_000;

    public int UdpResponseTimeoutMilliseconds { get; init; } = 10_000;

    public int MaximumUdpFlowsPerSession { get; init; } = 64;

    public int UdpFlowIdleTimeoutMilliseconds { get; init; } = 30_000;

    public RelayServerOptions ToOptions()
    {
        try
        {
            return new RelayServerOptions(
                MaximumConcurrentSessions,
                MaximumConcurrentUdpDatagrams,
                MaximumUdpDatagramSize,
                TimeSpan.FromMilliseconds(HandshakeTimeoutMilliseconds),
                TimeSpan.FromMilliseconds(SessionIdleTimeoutMilliseconds),
                TimeSpan.FromMilliseconds(UdpResponseTimeoutMilliseconds),
                MaximumUdpFlowsPerSession,
                TimeSpan.FromMilliseconds(UdpFlowIdleTimeoutMilliseconds));
        }
        catch (ArgumentOutOfRangeException exception)
        {
            throw new RelaySessionConfigurationException("Direct Relay limits are invalid.", exception);
        }
    }
}

public sealed class RelayPolicyFileMonitor
{
    private readonly string _path;
    private readonly RelayRuntimeConfiguration _baseline;
    private readonly RelayPolicyManager _policyManager;
    private readonly Action<string>? _log;

    public RelayPolicyFileMonitor(
        string path,
        RelayRuntimeConfiguration baseline,
        RelayPolicyManager policyManager,
        Action<string>? log = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        _path = Path.GetFullPath(path);
        _baseline = baseline ?? throw new ArgumentNullException(nameof(baseline));
        _policyManager = policyManager ?? throw new ArgumentNullException(nameof(policyManager));
        _log = log;
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(_baseline.PolicyReloadInterval);
        while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
        {
            RelayRuntimeConfiguration? candidate = null;
            try
            {
                candidate = await RelaySessionConfigurationLoader.LoadAsync(_path, cancellationToken)
                    .ConfigureAwait(false);
                if (!_baseline.HasSameStableSettings(candidate))
                {
                    Suspend("Direct Relay 的固定会话设置发生变化；需重启后才能恢复。");
                    continue;
                }

                if (_policyManager.MatchesLastAccepted(candidate.Policy))
                {
                    if (_policyManager.IsSuspended)
                    {
                        _policyManager.TryApply(candidate.Policy);
                    }

                    continue;
                }

                if (!_policyManager.TryApply(candidate.Policy))
                {
                    Suspend("Direct Relay 拒绝了回退或同代冲突策略；已保持阻断。");
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (RelaySessionConfigurationException)
            {
                Suspend("Direct Relay 会话配置无效；已保持阻断。");
            }
            finally
            {
                candidate?.Dispose();
            }
        }
    }

    private void Suspend(string message)
    {
        if (!_policyManager.IsSuspended)
        {
            _policyManager.Suspend();
            _log?.Invoke(message);
        }
    }
}
