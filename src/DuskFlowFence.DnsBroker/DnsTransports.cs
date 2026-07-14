using System.Net.Sockets;

namespace DuskFlowFence.DnsBroker;

public interface ICampusDnsTransport
{
    ValueTask<byte[]> QueryAsync(
        DnsQuery query,
        CampusDnsRoute route,
        CancellationToken cancellationToken);
}

public interface IExternalDnsTransport
{
    ValueTask<byte[]> QueryAsync(
        DnsQuery query,
        ExternalDnsRoute route,
        CancellationToken cancellationToken);
}

public interface IBoundSocketFactory
{
    Socket CreateBoundSocket(
        OutboundBinding binding,
        SocketType socketType,
        ProtocolType protocolType);
}

public sealed class DnsTransportException : Exception
{
    public DnsTransportException(string message)
        : base(message)
    {
    }

    public DnsTransportException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
