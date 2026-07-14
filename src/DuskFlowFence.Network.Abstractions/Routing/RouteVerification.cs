using System.Net;
using System.Net.Sockets;

namespace DuskFlowFence.Network.Abstractions.Routing;

public enum BestRouteQueryOutcome
{
    Succeeded,
    InvalidRequest,
    InterfaceNotFound,
    RouteNotFound,
    AddressFamilyNotSupported,
    NativeFailure,
}

public sealed record BestRouteQuery(
    ulong? InterfaceLuid,
    int? InterfaceIndex,
    IPAddress? SourceAddress,
    IPAddress DestinationAddress);

public sealed record BestRouteResult
{
    public required BestRouteQueryOutcome Outcome { get; init; }

    public uint NativeErrorCode { get; init; }

    public ulong? InterfaceLuid { get; init; }

    public int? InterfaceIndex { get; init; }

    public IPAddress? BestSourceAddress { get; init; }

    public IPAddress? DestinationPrefix { get; init; }

    public int PrefixLength { get; init; }

    public IPAddress? NextHop { get; init; }

    public uint RouteMetric { get; init; }

    public uint Protocol { get; init; }

    public bool Succeeded => Outcome == BestRouteQueryOutcome.Succeeded;
}

public interface IBestRouteResolver
{
    BestRouteResult GetBestRoute(BestRouteQuery query);
}

public enum RouteExitVerificationOutcome
{
    Verified,
    InvalidRequest,
    RouteQueryFailed,
    InterfaceMismatch,
    SourceAddressMismatch,
}

public sealed record PostConnectRouteVerificationRequest(
    ulong? ExpectedInterfaceLuid,
    int? ExpectedInterfaceIndex,
    IPAddress LocalSourceAddress,
    IPAddress RemoteAddress);

public sealed record RouteExitVerificationResult(
    RouteExitVerificationOutcome Outcome,
    BestRouteResult? BestRoute = null)
{
    public bool Verified => Outcome == RouteExitVerificationOutcome.Verified;
}

public sealed class RouteExitVerifier
{
    private readonly IBestRouteResolver _resolver;

    public RouteExitVerifier(IBestRouteResolver resolver)
    {
        ArgumentNullException.ThrowIfNull(resolver);
        _resolver = resolver;
    }

    public RouteExitVerificationResult Verify(
        PostConnectRouteVerificationRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if ((request.ExpectedInterfaceLuid is null or 0
                && request.ExpectedInterfaceIndex is null or <= 0)
            || request.LocalSourceAddress.AddressFamily
                != request.RemoteAddress.AddressFamily
            || request.LocalSourceAddress.AddressFamily is not (
                AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
            || IPAddress.Any.Equals(request.LocalSourceAddress)
            || IPAddress.IPv6Any.Equals(request.LocalSourceAddress))
        {
            return new RouteExitVerificationResult(
                RouteExitVerificationOutcome.InvalidRequest);
        }

        var route = _resolver.GetBestRoute(new BestRouteQuery(
            request.ExpectedInterfaceLuid,
            request.ExpectedInterfaceIndex,
            request.LocalSourceAddress,
            request.RemoteAddress));
        if (!route.Succeeded)
        {
            return new RouteExitVerificationResult(
                RouteExitVerificationOutcome.RouteQueryFailed,
                route);
        }

        if (request.ExpectedInterfaceLuid is { } luid
            && route.InterfaceLuid != luid
            || request.ExpectedInterfaceIndex is { } index
            && route.InterfaceIndex != index)
        {
            return new RouteExitVerificationResult(
                RouteExitVerificationOutcome.InterfaceMismatch,
                route);
        }

        if (!EqualsAddress(route.BestSourceAddress, request.LocalSourceAddress))
        {
            return new RouteExitVerificationResult(
                RouteExitVerificationOutcome.SourceAddressMismatch,
                route);
        }

        return new RouteExitVerificationResult(
            RouteExitVerificationOutcome.Verified,
            route);
    }

    private static bool EqualsAddress(IPAddress? left, IPAddress right)
    {
        if (left is null || left.AddressFamily != right.AddressFamily)
        {
            return false;
        }

        return left.GetAddressBytes().AsSpan().SequenceEqual(right.GetAddressBytes())
            && (left.AddressFamily != AddressFamily.InterNetworkV6
                || left.ScopeId == right.ScopeId
                || left.ScopeId == 0
                || right.ScopeId == 0);
    }
}
