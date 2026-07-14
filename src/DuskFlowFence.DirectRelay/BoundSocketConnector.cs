using System.Net;
using System.Net.Sockets;

namespace DuskFlowFence.DirectRelay;

public sealed class BoundSocketConnector : IOutboundConnector, IOutboundDatagramConnector
{
    private const SocketOptionName UnicastInterface = (SocketOptionName)31;
    private const int MaximumResolvedAddresses = 32;
    private readonly IHostResolver _resolver;
    private readonly IOutboundBindingVerifier _bindingVerifier;

    public BoundSocketConnector(
        IHostResolver resolver,
        IOutboundBindingVerifier? bindingVerifier = null)
    {
        _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
        _bindingVerifier = bindingVerifier ?? new SystemOutboundBindingVerifier();
    }

    public ValueTask<Socket> ConnectAsync(
        SocksDestination destination,
        RelayPolicySnapshot policy,
        CancellationToken cancellationToken) => ConnectCoreAsync(
            destination,
            policy,
            SocketType.Stream,
            ProtocolType.Tcp,
            cancellationToken);

    public ValueTask<Socket> ConnectDatagramAsync(
        SocksDestination destination,
        RelayPolicySnapshot policy,
        CancellationToken cancellationToken) => ConnectCoreAsync(
            destination,
            policy,
            SocketType.Dgram,
            ProtocolType.Udp,
            cancellationToken);

    private async ValueTask<Socket> ConnectCoreAsync(
        SocksDestination destination,
        RelayPolicySnapshot policy,
        SocketType socketType,
        ProtocolType protocolType,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentNullException.ThrowIfNull(policy);
        if (!policy.Enabled)
        {
            throw new OutboundConnectionException(
                SocketError.AccessDenied,
                new SocketException((int)SocketError.AccessDenied));
        }

        var addresses = await ResolveAddressesAsync(destination, cancellationToken).ConfigureAwait(false);
        var candidates = addresses
            .Where(static address => address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
            .Distinct()
            .Take(MaximumResolvedAddresses)
            .ToArray();

        if (candidates.Length == 0)
        {
            throw new OutboundConnectionException(
                SocketError.HostNotFound,
                new SocketException((int)SocketError.HostNotFound));
        }

        OutboundConnectionException? lastConnectionFailure = null;
        foreach (var address in candidates)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var binding = policy.GetBinding(address.AddressFamily, address);
            if (binding is null)
            {
                continue;
            }

            var socket = new Socket(address.AddressFamily, socketType, protocolType);
            try
            {
                ApplyBinding(socket, binding, address.AddressFamily);
                await socket.ConnectAsync(
                    new IPEndPoint(address, destination.Port),
                    cancellationToken).ConfigureAwait(false);
                _bindingVerifier.Verify(socket, binding);
                return socket;
            }
            catch (OutboundBindingException)
            {
                socket.Dispose();
                throw;
            }
            catch (OperationCanceledException)
            {
                socket.Dispose();
                throw;
            }
            catch (SocketException exception)
            {
                socket.Dispose();
                lastConnectionFailure = new OutboundConnectionException(exception.SocketErrorCode, exception);
            }
        }

        throw lastConnectionFailure
            ?? new OutboundConnectionException(
                SocketError.AddressFamilyNotSupported,
                new SocketException((int)SocketError.AddressFamilyNotSupported));
    }

    private async ValueTask<IReadOnlyList<IPAddress>> ResolveAddressesAsync(
        SocksDestination destination,
        CancellationToken cancellationToken)
    {
        if (destination.Address is not null)
        {
            return [destination.Address];
        }

        try
        {
            return await _resolver.ResolveAsync(destination.Host!, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception) when (exception is SocketException or IOException or InvalidDataException)
        {
            var socketError = exception is SocketException socketException
                ? socketException.SocketErrorCode
                : SocketError.HostNotFound;
            throw new OutboundConnectionException(socketError, exception);
        }
    }

    private static void ApplyBinding(Socket socket, OutboundBinding binding, AddressFamily addressFamily)
    {
        try
        {
            if (binding.InterfaceIndex is int interfaceIndex)
            {
                if (addressFamily == AddressFamily.InterNetwork)
                {
                    socket.SetSocketOption(
                        SocketOptionLevel.IP,
                        UnicastInterface,
                        IPAddress.HostToNetworkOrder(interfaceIndex));
                }
                else
                {
                    socket.SetSocketOption(
                        SocketOptionLevel.IPv6,
                        UnicastInterface,
                        interfaceIndex);
                }
            }

            if (binding.SourceAddress is not null)
            {
                if (binding.SourceAddress.AddressFamily != addressFamily)
                {
                    throw new ArgumentException("The source address family does not match the destination.");
                }

                socket.Bind(new IPEndPoint(binding.SourceAddress, 0));
            }
        }
        catch (Exception exception) when (exception is SocketException or ArgumentException)
        {
            throw new OutboundBindingException(
                "The configured interface index or source address could not be applied.",
                exception);
        }
    }
}
