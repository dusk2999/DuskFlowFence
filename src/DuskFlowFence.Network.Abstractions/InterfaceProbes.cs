using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;

namespace DuskFlowFence.Network.Abstractions;

public sealed record InterfaceBinding(
    Guid InterfaceGuid,
    int? Ipv4Index,
    int? Ipv6Index,
    IPAddress? Ipv4SourceAddress,
    IPAddress? Ipv6SourceAddress)
{
    public ulong? InterfaceLuid { get; init; }

    public static InterfaceBinding FromSnapshot(NetworkInterfaceSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        if (snapshot.InterfaceGuid is not { } interfaceGuid)
        {
            throw new ArgumentException(
                "The interface does not expose a Windows interface GUID.",
                nameof(snapshot));
        }

        return new InterfaceBinding(
            interfaceGuid,
            snapshot.Ipv4Index,
            snapshot.Ipv6Index,
            snapshot.GetPreferredSourceAddress(AddressFamily.InterNetwork),
            snapshot.GetPreferredSourceAddress(AddressFamily.InterNetworkV6))
        {
            InterfaceLuid = snapshot.InterfaceLuid,
        };
    }

    public IPAddress? GetSourceAddress(AddressFamily family)
    {
        return family switch
        {
            AddressFamily.InterNetwork => Ipv4SourceAddress,
            AddressFamily.InterNetworkV6 => Ipv6SourceAddress,
            _ => null,
        };
    }

    public int? GetInterfaceIndex(AddressFamily family)
    {
        return family switch
        {
            AddressFamily.InterNetwork => Ipv4Index,
            AddressFamily.InterNetworkV6 => Ipv6Index,
            _ => null,
        };
    }
}

public sealed record IcmpProbeRequest(
    InterfaceBinding Binding,
    IPAddress Target,
    TimeSpan Timeout);

public sealed record HttpsProbeRequest
{
    public required InterfaceBinding Binding { get; init; }

    public required Uri Uri { get; init; }

    public ImmutableArray<IPAddress> PinnedAddresses { get; init; } = [];

    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(4);

    public ImmutableHashSet<int> AcceptedStatusCodes { get; init; } =
        ImmutableHashSet.Create(200, 204);
}

public sealed record InterfaceProbeResult(
    InterfaceProbeOutcome Outcome,
    TimeSpan Elapsed,
    IPAddress? RemoteAddress = null,
    int? HttpStatusCode = null,
    string? ErrorCode = null)
{
    public bool Succeeded => Outcome == InterfaceProbeOutcome.Succeeded;
}

public interface IInterfaceProbe
{
    ValueTask<InterfaceProbeResult> ProbeIcmpAsync(
        IcmpProbeRequest request,
        CancellationToken cancellationToken = default);

    ValueTask<InterfaceProbeResult> ProbeHttpsAsync(
        HttpsProbeRequest request,
        CancellationToken cancellationToken = default);
}
