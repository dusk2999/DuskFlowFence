using System.Net;
using System.Net.Sockets;

namespace DuskFlowFence.DnsBroker;

public sealed class BoundSocketFactory : IBoundSocketFactory
{
    private const SocketOptionName UnicastInterface = (SocketOptionName)31;

    public Socket CreateBoundSocket(
        OutboundBinding binding,
        SocketType socketType,
        ProtocolType protocolType)
    {
        ArgumentNullException.ThrowIfNull(binding);
        binding.Validate(nameof(binding));

        var socket = new Socket(binding.SourceAddress.AddressFamily, socketType, protocolType);
        try
        {
            if (binding.SourceAddress.AddressFamily == AddressFamily.InterNetworkV6)
            {
                socket.DualMode = false;
            }

            if (!IPAddress.IsLoopback(binding.SourceAddress))
            {
                SetInterface(socket, binding);
            }

            socket.Bind(new IPEndPoint(binding.SourceAddress, 0));
            if (socketType == SocketType.Stream)
            {
                socket.NoDelay = true;
            }

            return socket;
        }
        catch (Exception exception) when (
            exception is SocketException or ArgumentException or NotSupportedException)
        {
            socket.Dispose();
            throw new DnsTransportException(
                "The configured DNS interface index or source address could not be bound.",
                exception);
        }
    }

    private static void SetInterface(Socket socket, OutboundBinding binding)
    {
        if (binding.SourceAddress.AddressFamily == AddressFamily.InterNetwork)
        {
            socket.SetSocketOption(
                SocketOptionLevel.IP,
                UnicastInterface,
                IPAddress.HostToNetworkOrder(binding.InterfaceIndex));
            return;
        }

        socket.SetSocketOption(
            SocketOptionLevel.IPv6,
            UnicastInterface,
            binding.InterfaceIndex);
    }
}
