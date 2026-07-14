using System.Net.Sockets;
using System.Runtime.Versioning;
using DuskFlowFence.Network.Abstractions.Routing;

namespace DuskFlowFence.Network.Windows;

[SupportedOSPlatform("windows")]
public sealed class WindowsBestRouteResolver : IBestRouteResolver
{
    private const uint ErrorInvalidParameter = 87;
    private const uint ErrorNotSupported = 50;
    private const uint ErrorNotFound = 1168;
    private const uint ErrorNetworkUnreachable = 1231;
    private const uint ErrorHostUnreachable = 1232;

    public BestRouteResult GetBestRoute(BestRouteQuery query)
    {
        ArgumentNullException.ThrowIfNull(query);
        if ((query.InterfaceLuid is null or 0
                && query.InterfaceIndex is null or <= 0)
            || query.DestinationAddress.AddressFamily is not (
                AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
            || query.SourceAddress is not null
            && query.SourceAddress.AddressFamily
                != query.DestinationAddress.AddressFamily)
        {
            return new BestRouteResult
            {
                Outcome = BestRouteQueryOutcome.InvalidRequest,
                NativeErrorCode = ErrorInvalidParameter,
            };
        }

        var native = WindowsIpHelper.QueryBestRoute(
            query.InterfaceLuid,
            query.InterfaceIndex,
            query.SourceAddress,
            query.DestinationAddress);
        if (native.NativeErrorCode != 0 || native.Route is null)
        {
            return new BestRouteResult
            {
                Outcome = MapError(native.NativeErrorCode),
                NativeErrorCode = native.NativeErrorCode,
            };
        }

        return new BestRouteResult
        {
            Outcome = BestRouteQueryOutcome.Succeeded,
            InterfaceLuid = native.Route.InterfaceLuid,
            InterfaceIndex = native.Route.InterfaceIndex,
            BestSourceAddress = native.Route.BestSourceAddress,
            DestinationPrefix = native.Route.DestinationPrefix,
            PrefixLength = native.Route.PrefixLength,
            NextHop = native.Route.NextHop,
            RouteMetric = native.Route.Metric,
            Protocol = native.Route.Protocol,
        };
    }

    private static BestRouteQueryOutcome MapError(uint errorCode)
    {
        return errorCode switch
        {
            ErrorInvalidParameter => BestRouteQueryOutcome.InvalidRequest,
            ErrorNotFound => BestRouteQueryOutcome.InterfaceNotFound,
            ErrorNetworkUnreachable or ErrorHostUnreachable =>
                BestRouteQueryOutcome.RouteNotFound,
            ErrorNotSupported => BestRouteQueryOutcome.AddressFamilyNotSupported,
            _ => BestRouteQueryOutcome.NativeFailure,
        };
    }
}
