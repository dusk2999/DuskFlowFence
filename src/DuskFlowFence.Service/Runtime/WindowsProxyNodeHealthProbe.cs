using System.Collections.Immutable;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using DuskFlowFence.Domain;
using DuskFlowFence.Network.Abstractions;

namespace DuskFlowFence.Service.Runtime;

public sealed record ProxyNodeHealthProbeResult(
    ProxyNodeHealth Health,
    string ReasonCode)
{
    public ProxyNodeProbeEvidence? Evidence { get; init; }

    /// <summary>
    /// True only after a valid SOCKS greeting was completed and the managed
    /// core received the outbound CONNECT/UDP request. Formal blocked evidence
    /// must never infer an attempted egress from a missing listener, bad SOCKS
    /// endpoint, or unstable process identity.
    /// </summary>
    public bool ManagedRequestIssued { get; init; }
}

public sealed record ProxyNodeProbeEvidence(
    string Transport,
    string LogicalTarget,
    DateTimeOffset StartedAt,
    DateTimeOffset CompletedAt,
    int CoreProcessId,
    string CorePath,
    DateTimeOffset CoreStartedAt,
    ImmutableArray<OwnedEgressSocket> OuterSockets);

public sealed record OwnedEgressSocket(
    string Transport,
    IPAddress LocalAddress,
    int LocalPort,
    IPAddress RemoteAddress,
    int RemotePort);

public interface IProxyNodeHealthProbe
{
    ValueTask<ProxyNodeHealthProbeResult> ProbeAsync(
        V2rayNRuntimeObservation observation,
        NetworkInterfaceSnapshot? selectedEgressInterface,
        CancellationToken cancellationToken = default);

    ValueTask<ProxyNodeHealthProbeResult> ProbeUdpAsync(
        V2rayNRuntimeObservation observation,
        NetworkInterfaceSnapshot? selectedMobileInterface,
        CancellationToken cancellationToken = default);

    ValueTask<ProxyNodeHealthProbeResult> ProbeIpv6Async(
        V2rayNRuntimeObservation observation,
        NetworkInterfaceSnapshot? selectedMobileInterface,
        CancellationToken cancellationToken = default);

    ValueTask<ProxyNodeHealthProbeResult> ProbeIpv6TargetAsync(
        V2rayNRuntimeObservation observation,
        NetworkInterfaceSnapshot? selectedMobileInterface,
        IPAddress target,
        CancellationToken cancellationToken = default) =>
        ProbeIpv6Async(observation, selectedMobileInterface, cancellationToken);

    ValueTask<ProxyNodeHealthProbeResult> ProbeDirectAsync(
        V2rayNRuntimeObservation observation,
        NetworkInterfaceSnapshot? selectedCampusInterface,
        int directRelayProcessId,
        string directRelayPath,
        IPAddress target,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Proves that the active v2rayN core accepts a SOCKS request for a
/// proxy-intended destination and that the same core owns a non-loopback
/// socket whose selected source address belongs to the policy-selected uplink.
/// Process existence alone is deliberately never treated as node health.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsProxyNodeHealthProbe : IProxyNodeHealthProbe
{
    private const string ProbeHost = "www.google.com";
    private const int ProbePort = 443;
    private static readonly TimeSpan EndpointTimeout = TimeSpan.FromSeconds(3);
    private static readonly IPAddress Ipv6ProbeAddress = IPAddress.Parse(
        "2606:4700:4700::1111");

    public async ValueTask<ProxyNodeHealthProbeResult> ProbeAsync(
        V2rayNRuntimeObservation observation,
        NetworkInterfaceSnapshot? selectedEgressInterface,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(observation);
        cancellationToken.ThrowIfCancellationRequested();

        if (observation.Status != V2rayNRuntimeStatus.Ready
            || observation.CoreProcessId is not > 0
            || string.IsNullOrWhiteSpace(observation.CoreExecutablePath))
        {
            return Unknown("v2rayn.node-probe-core-not-stable");
        }

        if (selectedEgressInterface is null)
        {
            return Unknown("v2rayn.node-probe-selected-egress-unavailable");
        }

        var sourceAddresses = selectedEgressInterface.UnicastAddresses
            .Select(static address => address.Address)
            .Where(IsUsableEgressAddress)
            .ToHashSet();
        if (sourceAddresses.Count == 0)
        {
            return Unknown("v2rayn.node-probe-selected-egress-address-unavailable");
        }

        var processId = observation.CoreProcessId.Value;
        if (!TryGetExactProcessIdentity(
                processId,
                observation.CoreExecutablePath,
                out var coreStartedAt))
        {
            return Unknown("v2rayn.node-probe-core-changed");
        }

        IReadOnlyList<IPEndPoint> listeners;
        try
        {
            listeners = WindowsOwnedSocketTable.GetLoopbackTcpListeners(processId);
        }
        catch (Win32Exception)
        {
            return Unknown("v2rayn.node-probe-socket-table-unavailable");
        }

        if (listeners.Count == 0)
        {
            return Unhealthy("v2rayn.node-probe-local-socks-unavailable");
        }

        var strongestFailure = SocksProbeOutcome.NotSocks;
        var managedRequestIssued = false;
        var startedAt = DateTimeOffset.UtcNow;
        foreach (var listener in listeners
                     .OrderByDescending(static endpoint => endpoint.Port == 10808)
                     .ThenBy(static endpoint => endpoint.Port)
                     .Take(24))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var attempt = await ProbeSocksEndpointAsync(
                listener,
                processId,
                sourceAddresses,
                cancellationToken).ConfigureAwait(false);
            managedRequestIssued |= attempt.ManagedRequestIssued;
            if (attempt.Outcome == SocksProbeOutcome.Healthy)
            {
                return new ProxyNodeHealthProbeResult(
                    ProxyNodeHealth.Healthy,
                    "v2rayn.node-probe-healthy-selected-egress")
                {
                    ManagedRequestIssued = true,
                    Evidence = CreateEvidence(
                        "Tcp",
                        $"{ProbeHost}:{ProbePort}",
                        startedAt,
                        processId,
                        observation.CoreExecutablePath,
                        coreStartedAt,
                        sourceAddresses),
                };
            }

            if (attempt.Outcome > strongestFailure)
            {
                strongestFailure = attempt.Outcome;
            }
        }

        var failed = strongestFailure switch
        {
            SocksProbeOutcome.NoSelectedEgress =>
                Unhealthy("v2rayn.node-probe-egress-not-selected"),
            SocksProbeOutcome.ProxyConnectFailed =>
                Unhealthy("v2rayn.node-probe-proxy-connect-failed"),
            _ => Unhealthy("v2rayn.node-probe-local-socks-unavailable"),
        };
        return failed with
        {
            ManagedRequestIssued = managedRequestIssued,
            Evidence = CreateEvidence(
                "Tcp",
                $"{ProbeHost}:{ProbePort}",
                startedAt,
                processId,
                observation.CoreExecutablePath,
                coreStartedAt,
                sourceAddresses),
        };
    }

    public ValueTask<ProxyNodeHealthProbeResult> ProbeUdpAsync(
        V2rayNRuntimeObservation observation,
        NetworkInterfaceSnapshot? selectedMobileInterface,
        CancellationToken cancellationToken = default) =>
        ProbeAdditionalTransportAsync(
            observation,
            selectedMobileInterface,
            ProbeTransport.Udp,
            ipv6Target: null,
            cancellationToken);

    public ValueTask<ProxyNodeHealthProbeResult> ProbeIpv6Async(
        V2rayNRuntimeObservation observation,
        NetworkInterfaceSnapshot? selectedMobileInterface,
        CancellationToken cancellationToken = default) =>
        ProbeAdditionalTransportAsync(
            observation,
            selectedMobileInterface,
            ProbeTransport.Ipv6Tcp,
            Ipv6ProbeAddress,
            cancellationToken);

    public ValueTask<ProxyNodeHealthProbeResult> ProbeIpv6TargetAsync(
        V2rayNRuntimeObservation observation,
        NetworkInterfaceSnapshot? selectedMobileInterface,
        IPAddress target,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (target.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return ValueTask.FromResult(
                Unknown("v2rayn.ipv6-probe-target-not-ipv6"));
        }

        return ProbeAdditionalTransportAsync(
            observation,
            selectedMobileInterface,
            ProbeTransport.Ipv6Tcp,
            target,
            cancellationToken);
    }

    public async ValueTask<ProxyNodeHealthProbeResult> ProbeDirectAsync(
        V2rayNRuntimeObservation observation,
        NetworkInterfaceSnapshot? selectedCampusInterface,
        int directRelayProcessId,
        string directRelayPath,
        IPAddress target,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(observation);
        ArgumentException.ThrowIfNullOrWhiteSpace(directRelayPath);
        ArgumentNullException.ThrowIfNull(target);
        if (target.AddressFamily != AddressFamily.InterNetwork
            || observation.Status != V2rayNRuntimeStatus.Ready
            || observation.CoreProcessId is not > 0
            || string.IsNullOrWhiteSpace(observation.CoreExecutablePath)
            || selectedCampusInterface is null
            || !TryGetExactProcessIdentity(
                directRelayProcessId,
                directRelayPath,
                out var relayStartedAt))
        {
            return Unknown("v2rayn.direct-rule-prerequisite-unavailable");
        }

        var campusSources = selectedCampusInterface.UnicastAddresses
            .Select(static address => address.Address)
            .Where(static address => address.AddressFamily == AddressFamily.InterNetwork)
            .Where(IsUsableEgressAddress)
            .ToHashSet();
        if (campusSources.Count == 0)
        {
            return Unknown("v2rayn.direct-rule-campus-source-unavailable");
        }

        IReadOnlyList<IPEndPoint> listeners;
        try
        {
            listeners = WindowsOwnedSocketTable.GetLoopbackTcpListeners(
                observation.CoreProcessId.Value);
        }
        catch (Win32Exception)
        {
            return Unknown("v2rayn.direct-rule-socket-table-unavailable");
        }

        var startedAt = DateTimeOffset.UtcNow;
        foreach (var listener in listeners
                     .OrderByDescending(static endpoint => endpoint.Port == 10808)
                     .ThenBy(static endpoint => endpoint.Port)
                     .Take(24))
        {
            if (await ProbeSocksDirectEndpointAsync(
                    listener,
                    directRelayProcessId,
                    campusSources,
                    target,
                    cancellationToken).ConfigureAwait(false))
            {
                return new ProxyNodeHealthProbeResult(
                    ProxyNodeHealth.Healthy,
                    "v2rayn.direct-rule-direct-relay-campus-egress")
                {
                    ManagedRequestIssued = true,
                    Evidence = CreateEvidence(
                        "Tcp",
                        $"{target}:443",
                        startedAt,
                        directRelayProcessId,
                        directRelayPath,
                        relayStartedAt,
                        campusSources),
                };
            }
        }

        return Unhealthy("v2rayn.direct-rule-direct-relay-proof-failed") with
        {
            Evidence = CreateEvidence(
                "Tcp",
                $"{target}:443",
                startedAt,
                directRelayProcessId,
                directRelayPath,
                relayStartedAt,
                campusSources),
        };
    }

    private static async ValueTask<ProxyNodeHealthProbeResult> ProbeAdditionalTransportAsync(
        V2rayNRuntimeObservation observation,
        NetworkInterfaceSnapshot? selectedMobileInterface,
        ProbeTransport transport,
        IPAddress? ipv6Target,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(observation);
        if (observation.Status != V2rayNRuntimeStatus.Ready
            || observation.CoreProcessId is not > 0
            || string.IsNullOrWhiteSpace(observation.CoreExecutablePath)
            || selectedMobileInterface is null)
        {
            return Unknown($"v2rayn.{transport}-probe-prerequisite-unavailable");
        }

        var sources = selectedMobileInterface.UnicastAddresses
            .Select(static address => address.Address)
            .Where(IsUsableEgressAddress)
            .ToHashSet();
        if (sources.Count == 0
            || !TryGetExactProcessIdentity(
                observation.CoreProcessId.Value,
                observation.CoreExecutablePath,
                out var coreStartedAt))
        {
            return Unknown($"v2rayn.{transport}-probe-core-changed");
        }

        IReadOnlyList<IPEndPoint> listeners;
        try
        {
            listeners = WindowsOwnedSocketTable.GetLoopbackTcpListeners(
                observation.CoreProcessId.Value);
        }
        catch (Win32Exception)
        {
            return Unknown($"v2rayn.{transport}-probe-socket-table-unavailable");
        }

        var startedAt = DateTimeOffset.UtcNow;
        var managedRequestIssued = false;
        foreach (var listener in listeners
                     .OrderByDescending(static endpoint => endpoint.Port == 10808)
                     .ThenBy(static endpoint => endpoint.Port)
                     .Take(24))
        {
            var attempt = transport == ProbeTransport.Udp
                ? await ProbeSocksUdpEndpointAsync(
                    listener,
                    observation.CoreProcessId.Value,
                    sources,
                    cancellationToken).ConfigureAwait(false)
                : await ProbeSocksIpv6EndpointAsync(
                    listener,
                    observation.CoreProcessId.Value,
                    sources,
                    ipv6Target!,
                    cancellationToken).ConfigureAwait(false);
            managedRequestIssued |= attempt.ManagedRequestIssued;
            if (attempt.Healthy)
            {
                return new ProxyNodeHealthProbeResult(
                    ProxyNodeHealth.Healthy,
                    transport == ProbeTransport.Udp
                        ? "v2rayn.udp-probe-healthy-mobile-egress"
                        : "v2rayn.ipv6-probe-healthy-mobile-egress")
                {
                    ManagedRequestIssued = true,
                    Evidence = CreateEvidence(
                        transport == ProbeTransport.Udp ? "Udp" : "Ipv6Tcp",
                        transport == ProbeTransport.Udp
                            ? "1.1.1.1:53"
                            : $"[{ipv6Target}]:443",
                        startedAt,
                        observation.CoreProcessId.Value,
                        observation.CoreExecutablePath,
                        coreStartedAt,
                        sources),
                };
            }
        }

        return Unhealthy(transport == ProbeTransport.Udp
            ? "v2rayn.udp-probe-failed"
            : "v2rayn.ipv6-probe-failed") with
        {
            ManagedRequestIssued = managedRequestIssued,
            Evidence = CreateEvidence(
                transport == ProbeTransport.Udp ? "Udp" : "Ipv6Tcp",
                transport == ProbeTransport.Udp
                    ? "1.1.1.1:53"
                    : $"[{ipv6Target}]:443",
                startedAt,
                observation.CoreProcessId.Value,
                observation.CoreExecutablePath,
                coreStartedAt,
                sources),
        };
    }

    private static async ValueTask<SocksProbeAttempt> ProbeSocksEndpointAsync(
        IPEndPoint endpoint,
        int processId,
        IReadOnlySet<IPAddress> sourceAddresses,
        CancellationToken cancellationToken)
    {
        var managedRequestIssued = false;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken);
        timeout.CancelAfter(EndpointTimeout);
        try
        {
            using var client = new TcpClient(endpoint.AddressFamily);
            await client.ConnectAsync(endpoint, timeout.Token).ConfigureAwait(false);
            using var stream = client.GetStream();
            await stream.WriteAsync(
                new byte[] { 0x05, 0x01, 0x00 },
                timeout.Token).ConfigureAwait(false);
            var greeting = new byte[2];
            await stream.ReadExactlyAsync(greeting, timeout.Token).ConfigureAwait(false);
            if (greeting[0] != 0x05 || greeting[1] != 0x00)
            {
                return new(SocksProbeOutcome.NotSocks, ManagedRequestIssued: false);
            }

            var host = System.Text.Encoding.ASCII.GetBytes(ProbeHost);
            var request = new byte[7 + host.Length];
            request[0] = 0x05;
            request[1] = 0x01;
            request[2] = 0x00;
            request[3] = 0x03;
            request[4] = checked((byte)host.Length);
            host.CopyTo(request, 5);
            request[^2] = checked((byte)(ProbePort >> 8));
            request[^1] = unchecked((byte)(ProbePort & 0xff));
            await stream.WriteAsync(request, timeout.Token).ConfigureAwait(false);
            managedRequestIssued = true;

            var reply = new byte[4];
            await stream.ReadExactlyAsync(reply, timeout.Token).ConfigureAwait(false);
            if (reply[0] != 0x05)
            {
                return new(SocksProbeOutcome.NotSocks, managedRequestIssued);
            }

            if (reply[1] != 0x00)
            {
                return new(SocksProbeOutcome.ProxyConnectFailed, managedRequestIssued);
            }

            await ConsumeSocksBoundAddressAsync(
                stream,
                reply[3],
                timeout.Token).ConfigureAwait(false);

            for (var attempt = 0; attempt < 8; attempt++)
            {
                if (WindowsOwnedSocketTable.HasEgressSocketBoundToAny(
                        processId,
                        sourceAddresses))
                {
                    return new(SocksProbeOutcome.Healthy, managedRequestIssued);
                }

                await Task.Delay(TimeSpan.FromMilliseconds(100), timeout.Token)
                    .ConfigureAwait(false);
            }

            return new(SocksProbeOutcome.NoSelectedEgress, managedRequestIssued);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new(SocksProbeOutcome.NotSocks, managedRequestIssued);
        }
        catch (Exception exception) when (
            exception is IOException
                or SocketException
                or ObjectDisposedException
                or Win32Exception)
        {
            return new(SocksProbeOutcome.NotSocks, managedRequestIssued);
        }
    }

    private static async ValueTask<SocksTransportProbeAttempt> ProbeSocksIpv6EndpointAsync(
        IPEndPoint endpoint,
        int processId,
        IReadOnlySet<IPAddress> sourceAddresses,
        IPAddress target,
        CancellationToken cancellationToken)
    {
        var managedRequestIssued = false;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken);
        timeout.CancelAfter(EndpointTimeout);
        try
        {
            using var client = new TcpClient(endpoint.AddressFamily);
            await client.ConnectAsync(endpoint, timeout.Token).ConfigureAwait(false);
            using var stream = client.GetStream();
            if (!await NegotiateNoAuthenticationAsync(stream, timeout.Token)
                    .ConfigureAwait(false))
            {
                return new(Healthy: false, ManagedRequestIssued: false);
            }

            var addressBytes = target.GetAddressBytes();
            var request = new byte[4 + addressBytes.Length + 2];
            request[0] = 0x05;
            request[1] = 0x01;
            request[2] = 0x00;
            request[3] = 0x04;
            addressBytes.CopyTo(request, 4);
            request[^2] = 0x01;
            request[^1] = 0xbb;
            await stream.WriteAsync(request, timeout.Token).ConfigureAwait(false);
            managedRequestIssued = true;
            var reply = new byte[4];
            await stream.ReadExactlyAsync(reply, timeout.Token).ConfigureAwait(false);
            if (reply[0] != 0x05 || reply[1] != 0x00)
            {
                return new(Healthy: false, managedRequestIssued);
            }

            await ConsumeSocksBoundAddressAsync(stream, reply[3], timeout.Token)
                .ConfigureAwait(false);
            var healthy = await WaitForMobileEgressAsync(
                processId,
                sourceAddresses,
                timeout.Token).ConfigureAwait(false);
            return new(healthy, managedRequestIssued);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new(Healthy: false, managedRequestIssued);
        }
        catch (Exception exception) when (
            exception is IOException
                or SocketException
                or ObjectDisposedException
                or Win32Exception)
        {
            return new(Healthy: false, managedRequestIssued);
        }
    }

    private static async ValueTask<SocksTransportProbeAttempt> ProbeSocksUdpEndpointAsync(
        IPEndPoint endpoint,
        int processId,
        IReadOnlySet<IPAddress> sourceAddresses,
        CancellationToken cancellationToken)
    {
        var managedRequestIssued = false;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken);
        timeout.CancelAfter(EndpointTimeout);
        try
        {
            using var control = new TcpClient(endpoint.AddressFamily);
            await control.ConnectAsync(endpoint, timeout.Token).ConfigureAwait(false);
            using var stream = control.GetStream();
            if (!await NegotiateNoAuthenticationAsync(stream, timeout.Token)
                    .ConfigureAwait(false))
            {
                return new(Healthy: false, ManagedRequestIssued: false);
            }

            using var udp = new UdpClient(endpoint.AddressFamily);
            var clientAddress = endpoint.AddressFamily == AddressFamily.InterNetwork
                ? IPAddress.Loopback
                : IPAddress.IPv6Loopback;
            udp.Client.Bind(new IPEndPoint(clientAddress, 0));
            var local = (IPEndPoint)udp.Client.LocalEndPoint!;
            var localBytes = local.Address.GetAddressBytes();
            var associate = new byte[4 + localBytes.Length + 2];
            associate[0] = 0x05;
            associate[1] = 0x03;
            associate[2] = 0x00;
            associate[3] = endpoint.AddressFamily == AddressFamily.InterNetwork
                ? (byte)0x01
                : (byte)0x04;
            localBytes.CopyTo(associate, 4);
            associate[^2] = checked((byte)(local.Port >> 8));
            associate[^1] = unchecked((byte)(local.Port & 0xff));
            await stream.WriteAsync(associate, timeout.Token).ConfigureAwait(false);

            var reply = new byte[4];
            await stream.ReadExactlyAsync(reply, timeout.Token).ConfigureAwait(false);
            if (reply[0] != 0x05 || reply[1] != 0x00)
            {
                return new(Healthy: false, managedRequestIssued);
            }

            var relay = await ReadSocksBoundEndpointAsync(
                stream,
                reply[3],
                endpoint.Address,
                timeout.Token).ConfigureAwait(false);
            var transactionId = unchecked((ushort)Random.Shared.Next(1, ushort.MaxValue));
            var dnsQuery = CreateDnsQuery(transactionId);
            var destination = IPAddress.Parse("1.1.1.1").GetAddressBytes();
            var datagram = new byte[10 + dnsQuery.Length];
            datagram[0] = 0x00;
            datagram[1] = 0x00;
            datagram[2] = 0x00;
            datagram[3] = 0x01;
            destination.CopyTo(datagram, 4);
            datagram[8] = 0x00;
            datagram[9] = 0x35;
            dnsQuery.CopyTo(datagram, 10);
            await udp.SendAsync(datagram, relay, timeout.Token).ConfigureAwait(false);
            managedRequestIssued = true;
            var response = await udp.ReceiveAsync(timeout.Token).ConfigureAwait(false);
            var offset = GetSocksUdpPayloadOffset(response.Buffer);
            if (offset < 0
                || response.Buffer.Length < offset + 2
                || response.Buffer[offset] != unchecked((byte)(transactionId >> 8))
                || response.Buffer[offset + 1] != unchecked((byte)transactionId))
            {
                return new(Healthy: false, managedRequestIssued);
            }

            var healthy = await WaitForMobileEgressAsync(
                processId,
                sourceAddresses,
                timeout.Token).ConfigureAwait(false);
            return new(healthy, managedRequestIssued);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new(Healthy: false, managedRequestIssued);
        }
        catch (Exception exception) when (
            exception is IOException
                or SocketException
                or ObjectDisposedException
                or Win32Exception
                or ArgumentException)
        {
            return new(Healthy: false, managedRequestIssued);
        }
    }

    private static async ValueTask<bool> NegotiateNoAuthenticationAsync(
        NetworkStream stream,
        CancellationToken cancellationToken)
    {
        await stream.WriteAsync(
            new byte[] { 0x05, 0x01, 0x00 },
            cancellationToken).ConfigureAwait(false);
        var greeting = new byte[2];
        await stream.ReadExactlyAsync(greeting, cancellationToken).ConfigureAwait(false);
        return greeting[0] == 0x05 && greeting[1] == 0x00;
    }

    private static async ValueTask<IPEndPoint> ReadSocksBoundEndpointAsync(
        NetworkStream stream,
        byte addressType,
        IPAddress controlAddress,
        CancellationToken cancellationToken)
    {
        IPAddress address;
        switch (addressType)
        {
            case 0x01:
                {
                    var bytes = new byte[4];
                    await stream.ReadExactlyAsync(bytes, cancellationToken).ConfigureAwait(false);
                    address = new IPAddress(bytes);
                    break;
                }
            case 0x04:
                {
                    var bytes = new byte[16];
                    await stream.ReadExactlyAsync(bytes, cancellationToken).ConfigureAwait(false);
                    address = new IPAddress(bytes);
                    break;
                }
            case 0x03:
                {
                    var length = new byte[1];
                    await stream.ReadExactlyAsync(length, cancellationToken).ConfigureAwait(false);
                    var bytes = new byte[length[0]];
                    await stream.ReadExactlyAsync(bytes, cancellationToken).ConfigureAwait(false);
                    address = IPAddress.TryParse(
                        System.Text.Encoding.ASCII.GetString(bytes),
                        out var parsed)
                            ? parsed
                            : controlAddress;
                    break;
                }
            default:
                throw new IOException("The SOCKS reply used an unsupported address type.");
        }

        var portBytes = new byte[2];
        await stream.ReadExactlyAsync(portBytes, cancellationToken).ConfigureAwait(false);
        var port = (portBytes[0] << 8) | portBytes[1];
        if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any))
        {
            address = controlAddress;
        }

        return new IPEndPoint(address, port);
    }

    private static async ValueTask<bool> WaitForMobileEgressAsync(
        int processId,
        IReadOnlySet<IPAddress> sourceAddresses,
        CancellationToken cancellationToken)
    {
        for (var attempt = 0; attempt < 8; attempt++)
        {
            if (WindowsOwnedSocketTable.HasEgressSocketBoundToAny(
                    processId,
                    sourceAddresses))
            {
                return true;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(100), cancellationToken)
                .ConfigureAwait(false);
        }

        return false;
    }

    private static byte[] CreateDnsQuery(ushort transactionId)
    {
        var labels = new[] { "www", "google", "com" };
        var length = 12 + labels.Sum(static label => label.Length + 1) + 1 + 4;
        var query = new byte[length];
        query[0] = unchecked((byte)(transactionId >> 8));
        query[1] = unchecked((byte)transactionId);
        query[2] = 0x01;
        query[5] = 0x01;
        var offset = 12;
        foreach (var label in labels)
        {
            query[offset++] = checked((byte)label.Length);
            System.Text.Encoding.ASCII.GetBytes(label).CopyTo(query, offset);
            offset += label.Length;
        }

        query[offset++] = 0x00;
        query[offset++] = 0x00;
        query[offset++] = 0x01;
        query[offset++] = 0x00;
        query[offset] = 0x01;
        return query;
    }

    private static int GetSocksUdpPayloadOffset(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0)
        {
            return -1;
        }

        return packet[3] switch
        {
            0x01 when packet.Length >= 10 => 10,
            0x04 when packet.Length >= 22 => 22,
            0x03 when packet.Length >= 5 && packet.Length >= 7 + packet[4] =>
                7 + packet[4],
            _ => -1,
        };
    }

    private static async ValueTask ConsumeSocksBoundAddressAsync(
        NetworkStream stream,
        byte addressType,
        CancellationToken cancellationToken)
    {
        var addressLength = addressType switch
        {
            0x01 => 4,
            0x04 => 16,
            0x03 => -1,
            _ => throw new IOException("The SOCKS reply used an unsupported address type."),
        };
        if (addressLength < 0)
        {
            var length = new byte[1];
            await stream.ReadExactlyAsync(length, cancellationToken).ConfigureAwait(false);
            addressLength = length[0];
        }

        var remainder = new byte[checked(addressLength + 2)];
        await stream.ReadExactlyAsync(remainder, cancellationToken).ConfigureAwait(false);
    }

    private static async ValueTask<bool> ProbeSocksDirectEndpointAsync(
        IPEndPoint endpoint,
        int directRelayProcessId,
        HashSet<IPAddress> campusSources,
        IPAddress target,
        CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken);
        timeout.CancelAfter(EndpointTimeout);
        try
        {
            using var client = new TcpClient(endpoint.AddressFamily);
            await client.ConnectAsync(endpoint, timeout.Token).ConfigureAwait(false);
            using var stream = client.GetStream();
            if (!await NegotiateNoAuthenticationAsync(stream, timeout.Token)
                    .ConfigureAwait(false))
            {
                return false;
            }

            var targetBytes = target.GetAddressBytes();
            var request = new byte[4 + targetBytes.Length + 2];
            request[0] = 0x05;
            request[1] = 0x01;
            request[2] = 0x00;
            request[3] = 0x01;
            targetBytes.CopyTo(request, 4);
            request[^2] = 0x01;
            request[^1] = 0xbb;
            await stream.WriteAsync(request, timeout.Token).ConfigureAwait(false);
            var reply = new byte[4];
            await stream.ReadExactlyAsync(reply, timeout.Token).ConfigureAwait(false);
            if (reply[0] != 0x05 || reply[1] != 0x00)
            {
                return false;
            }
            await ConsumeSocksBoundAddressAsync(stream, reply[3], timeout.Token)
                .ConfigureAwait(false);

            for (var attempt = 0; attempt < 8; attempt++)
            {
                if (WindowsOwnedSocketTable.GetEgressSockets(directRelayProcessId)
                    .Any(socket =>
                        campusSources.Contains(socket.LocalAddress)
                        && socket.RemoteAddress.Equals(target)
                        && socket.RemotePort == 443))
                {
                    return true;
                }
                await Task.Delay(TimeSpan.FromMilliseconds(100), timeout.Token)
                    .ConfigureAwait(false);
            }
            return false;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return false;
        }
        catch (Exception exception) when (exception is
            IOException or SocketException or ObjectDisposedException or Win32Exception)
        {
            return false;
        }
    }

    private static bool IsUsableEgressAddress(IPAddress address) =>
        !IPAddress.IsLoopback(address)
        && !address.Equals(IPAddress.Any)
        && !address.Equals(IPAddress.IPv6Any)
        && !(address.AddressFamily == AddressFamily.InterNetworkV6
             && address.IsIPv6LinkLocal);

    private static ProxyNodeProbeEvidence CreateEvidence(
        string transport,
        string logicalTarget,
        DateTimeOffset startedAt,
        int processId,
        string corePath,
        DateTimeOffset coreStartedAt,
        HashSet<IPAddress> sources) => new(
        transport,
        logicalTarget,
        startedAt,
        DateTimeOffset.UtcNow,
        processId,
        corePath,
        coreStartedAt,
        WindowsOwnedSocketTable.GetEgressSockets(processId)
            .Where(socket => sources.Contains(socket.LocalAddress))
            .ToImmutableArray());

    private static bool TryGetExactProcessIdentity(
        int processId,
        string expectedPath,
        out DateTimeOffset startedAt)
    {
        startedAt = default;
        try
        {
            using var process = Process.GetProcessById(processId);
            var actualPath = process.MainModule?.FileName;
            var matches = actualPath is not null
                && string.Equals(
                    Path.GetFullPath(actualPath),
                    Path.GetFullPath(expectedPath),
                    StringComparison.OrdinalIgnoreCase);
            if (matches)
            {
                startedAt = process.StartTime.ToUniversalTime();
            }
            return matches;
        }
        catch (Exception exception) when (
            exception is ArgumentException
                or InvalidOperationException
                or Win32Exception
                or NotSupportedException)
        {
            return false;
        }
    }

    private static ProxyNodeHealthProbeResult Unknown(string reasonCode) =>
        new(ProxyNodeHealth.Unknown, reasonCode);

    private static ProxyNodeHealthProbeResult Unhealthy(string reasonCode) =>
        new(ProxyNodeHealth.Unhealthy, reasonCode);

    private enum SocksProbeOutcome
    {
        NotSocks = 0,
        ProxyConnectFailed = 1,
        NoSelectedEgress = 2,
        Healthy = 3,
    }

    private readonly record struct SocksProbeAttempt(
        SocksProbeOutcome Outcome,
        bool ManagedRequestIssued);

    private readonly record struct SocksTransportProbeAttempt(
        bool Healthy,
        bool ManagedRequestIssued);

    private enum ProbeTransport
    {
        Udp,
        Ipv6Tcp,
    }
}

[SupportedOSPlatform("windows")]
internal static class WindowsOwnedSocketTable
{
    private const int AddressFamilyIpv4 = 2;
    private const int AddressFamilyIpv6 = 23;
    private const uint ErrorInsufficientBuffer = 122;
    private const uint NoError = 0;
    private const uint TcpStateListen = 2;
    private const uint TcpStateEstablished = 5;

    public static IReadOnlyList<IPEndPoint> GetLoopbackTcpListeners(int processId)
    {
        var result = new List<IPEndPoint>();
        ReadTcp4(row =>
        {
            if (row.OwningProcessId != processId || row.State != TcpStateListen)
            {
                return;
            }

            var address = new IPAddress(row.LocalAddress);
            if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any))
            {
                result.Add(new IPEndPoint(IPAddress.Loopback, DecodePort(row.LocalPort)));
            }
        });
        ReadTcp6(row =>
        {
            if (row.OwningProcessId != processId || row.State != TcpStateListen)
            {
                return;
            }

            var address = new IPAddress(row.LocalAddress, row.LocalScopeId);
            if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.IPv6Any))
            {
                result.Add(new IPEndPoint(IPAddress.IPv6Loopback, DecodePort(row.LocalPort)));
            }
        });
        return result
            .DistinctBy(static endpoint => string.Concat(
                endpoint.Address,
                ":",
                endpoint.Port))
            .ToArray();
    }

    public static bool HasEgressSocketBoundToAny(
        int processId,
        IReadOnlySet<IPAddress> sourceAddresses)
    {
        var found = false;
        ReadTcp4(row =>
        {
            if (found
                || row.OwningProcessId != processId
                || row.State != TcpStateEstablished)
            {
                return;
            }

            var local = new IPAddress(row.LocalAddress);
            var remote = new IPAddress(row.RemoteAddress);
            found = sourceAddresses.Contains(local)
                && !IPAddress.IsLoopback(remote)
                && !remote.Equals(IPAddress.Any);
        });
        if (found)
        {
            return true;
        }

        ReadTcp6(row =>
        {
            if (found
                || row.OwningProcessId != processId
                || row.State != TcpStateEstablished)
            {
                return;
            }

            var local = new IPAddress(row.LocalAddress, row.LocalScopeId);
            var remote = new IPAddress(row.RemoteAddress, row.RemoteScopeId);
            found = sourceAddresses.Contains(local)
                && !IPAddress.IsLoopback(remote)
                && !remote.Equals(IPAddress.IPv6Any);
        });
        if (found)
        {
            return true;
        }

        ReadUdp4(row =>
        {
            if (!found && row.OwningProcessId == processId)
            {
                found = sourceAddresses.Contains(new IPAddress(row.LocalAddress));
            }
        });
        if (found)
        {
            return true;
        }

        ReadUdp6(row =>
        {
            if (!found && row.OwningProcessId == processId)
            {
                found = sourceAddresses.Contains(new IPAddress(
                    row.LocalAddress,
                    row.LocalScopeId));
            }
        });
        return found;
    }

    public static IReadOnlyList<OwnedEgressSocket> GetEgressSockets(int processId)
    {
        var result = new List<OwnedEgressSocket>();
        ReadTcp4(row =>
        {
            if (row.OwningProcessId == processId && row.State == TcpStateEstablished)
            {
                var local = new IPAddress(row.LocalAddress);
                var remote = new IPAddress(row.RemoteAddress);
                if (!IPAddress.IsLoopback(remote) && !remote.Equals(IPAddress.Any))
                {
                    result.Add(new OwnedEgressSocket(
                        "Tcp",
                        local,
                        DecodePort(row.LocalPort),
                        remote,
                        DecodePort(row.RemotePort)));
                }
            }
        });
        ReadTcp6(row =>
        {
            if (row.OwningProcessId == processId && row.State == TcpStateEstablished)
            {
                var local = new IPAddress(row.LocalAddress, row.LocalScopeId);
                var remote = new IPAddress(row.RemoteAddress, row.RemoteScopeId);
                if (!IPAddress.IsLoopback(remote) && !remote.Equals(IPAddress.IPv6Any))
                {
                    result.Add(new OwnedEgressSocket(
                        "Tcp",
                        local,
                        DecodePort(row.LocalPort),
                        remote,
                        DecodePort(row.RemotePort)));
                }
            }
        });
        return result
            .Distinct()
            .OrderBy(static item => item.LocalAddress.ToString(), StringComparer.Ordinal)
            .ThenBy(static item => item.LocalPort)
            .ThenBy(static item => item.RemoteAddress.ToString(), StringComparer.Ordinal)
            .ThenBy(static item => item.RemotePort)
            .ToArray();
    }

    private static void ReadTcp4(Action<Tcp4OwnerPidRow> visit) =>
        ReadTable(
            AddressFamilyIpv4,
            TcpTableClass.OwnerPidAll,
            GetExtendedTcpTable,
            visit);

    private static void ReadTcp6(Action<Tcp6OwnerPidRow> visit) =>
        ReadTable(
            AddressFamilyIpv6,
            TcpTableClass.OwnerPidAll,
            GetExtendedTcpTable,
            visit);

    private static void ReadUdp4(Action<Udp4OwnerPidRow> visit) =>
        ReadTable(
            AddressFamilyIpv4,
            UdpTableClass.OwnerPid,
            GetExtendedUdpTable,
            visit);

    private static void ReadUdp6(Action<Udp6OwnerPidRow> visit) =>
        ReadTable(
            AddressFamilyIpv6,
            UdpTableClass.OwnerPid,
            GetExtendedUdpTable,
            visit);

    private static void ReadTable<TRow, TClass>(
        int addressFamily,
        TClass tableClass,
        TableReader<TClass> read,
        Action<TRow> visit)
        where TRow : struct
        where TClass : struct, Enum
    {
        var size = 0;
        var result = read(
            IntPtr.Zero,
            ref size,
            order: false,
            addressFamily,
            tableClass,
            reserved: 0);
        if (result is not (ErrorInsufficientBuffer or NoError) || size < sizeof(int))
        {
            throw new Win32Exception(checked((int)result));
        }

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            result = read(
                buffer,
                ref size,
                order: false,
                addressFamily,
                tableClass,
                reserved: 0);
            if (result != NoError)
            {
                throw new Win32Exception(checked((int)result));
            }

            var count = Marshal.ReadInt32(buffer);
            var rowSize = Marshal.SizeOf<TRow>();
            var row = IntPtr.Add(buffer, sizeof(int));
            for (var index = 0; index < count; index++)
            {
                visit(Marshal.PtrToStructure<TRow>(row));
                row = IntPtr.Add(row, rowSize);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static int DecodePort(uint networkOrderPort) =>
        unchecked((ushort)IPAddress.NetworkToHostOrder(
            unchecked((short)networkOrderPort)));

    private delegate uint TableReader<TClass>(
        IntPtr table,
        ref int size,
        [MarshalAs(UnmanagedType.Bool)] bool order,
        int addressFamily,
        TClass tableClass,
        uint reserved)
        where TClass : struct, Enum;

    private enum TcpTableClass
    {
        OwnerPidAll = 5,
    }

    private enum UdpTableClass
    {
        OwnerPid = 1,
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct Tcp4OwnerPidRow
    {
        public readonly uint State;
        public readonly uint LocalAddress;
        public readonly uint LocalPort;
        public readonly uint RemoteAddress;
        public readonly uint RemotePort;
        public readonly int OwningProcessId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Tcp6OwnerPidRow
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] LocalAddress;

        public uint LocalScopeId;
        public uint LocalPort;

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] RemoteAddress;

        public uint RemoteScopeId;
        public uint RemotePort;
        public uint State;
        public int OwningProcessId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct Udp4OwnerPidRow
    {
        public readonly uint LocalAddress;
        public readonly uint LocalPort;
        public readonly int OwningProcessId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Udp6OwnerPidRow
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] LocalAddress;

        public uint LocalScopeId;
        public uint LocalPort;
        public int OwningProcessId;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr table,
        ref int size,
        [MarshalAs(UnmanagedType.Bool)] bool order,
        int addressFamily,
        TcpTableClass tableClass,
        uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(
        IntPtr table,
        ref int size,
        [MarshalAs(UnmanagedType.Bool)] bool order,
        int addressFamily,
        UdpTableClass tableClass,
        uint reserved);
}
