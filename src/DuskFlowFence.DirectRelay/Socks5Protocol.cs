using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace DuskFlowFence.DirectRelay;

internal enum Socks5Reply : byte
{
    Succeeded = 0x00,
    GeneralFailure = 0x01,
    ConnectionNotAllowed = 0x02,
    NetworkUnreachable = 0x03,
    HostUnreachable = 0x04,
    ConnectionRefused = 0x05,
    TtlExpired = 0x06,
    CommandNotSupported = 0x07,
    AddressTypeNotSupported = 0x08,
}

internal enum Socks5Command : byte
{
    Connect = 0x01,
    Bind = 0x02,
    UdpAssociate = 0x03,
}

internal sealed record Socks5Request(Socks5Command Command, SocksDestination Destination);

internal readonly record struct Socks5UdpDatagram(SocksDestination Destination, int PayloadOffset);

internal sealed class SocksProtocolException : Exception
{
    public SocksProtocolException(Socks5Reply reply, string message)
        : base(message)
    {
        Reply = reply;
    }

    public Socks5Reply Reply { get; }
}

internal static class Socks5Protocol
{
    private const byte Version = 0x05;
    private const byte UsernamePasswordAuthentication = 0x02;
    private const byte NoAcceptableMethods = 0xff;
    private const byte UsernamePasswordVersion = 0x01;

    public static async ValueTask<bool> NegotiateUsernamePasswordAsync(
        Stream stream,
        IRelayCredentialVerifier credentialVerifier,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(credentialVerifier);
        var header = new byte[2];
        await ReadExactlyAsync(stream, header, cancellationToken).ConfigureAwait(false);
        if (header[0] != Version || header[1] == 0)
        {
            await stream.WriteAsync(
                new byte[] { Version, NoAcceptableMethods },
                cancellationToken).ConfigureAwait(false);
            return false;
        }

        var methods = new byte[header[1]];
        await ReadExactlyAsync(stream, methods, cancellationToken).ConfigureAwait(false);
        var acceptsRequiredMethod = methods.Contains(UsernamePasswordAuthentication);
        await stream.WriteAsync(
            new byte[]
            {
                Version,
                acceptsRequiredMethod ? UsernamePasswordAuthentication : NoAcceptableMethods,
            },
            cancellationToken).ConfigureAwait(false);
        if (!acceptsRequiredMethod)
        {
            return false;
        }

        return await AuthenticateAsync(stream, credentialVerifier, cancellationToken).ConfigureAwait(false);
    }

    public static async ValueTask<Socks5Request> ReadRequestAsync(
        Stream stream,
        CancellationToken cancellationToken)
    {
        var header = new byte[4];
        await ReadExactlyAsync(stream, header, cancellationToken).ConfigureAwait(false);

        if (header[0] != Version || header[2] != 0)
        {
            throw new SocksProtocolException(Socks5Reply.GeneralFailure, "Invalid SOCKS5 request header.");
        }

        var command = (Socks5Command)header[1];
        var addressType = (SocksAddressType)header[3];
        var destination = addressType switch
        {
            SocksAddressType.IPv4 => await ReadAddressAsync(stream, 4, cancellationToken).ConfigureAwait(false),
            SocksAddressType.IPv6 => await ReadAddressAsync(stream, 16, cancellationToken).ConfigureAwait(false),
            SocksAddressType.DomainName => await ReadDomainAsync(stream, cancellationToken).ConfigureAwait(false),
            _ => throw new SocksProtocolException(
                Socks5Reply.AddressTypeNotSupported,
                "Unsupported SOCKS5 address type."),
        };

        var portBytes = new byte[2];
        await ReadExactlyAsync(stream, portBytes, cancellationToken).ConfigureAwait(false);
        var port = BinaryPrimitives.ReadUInt16BigEndian(portBytes);
        if (command is not (Socks5Command.Connect or Socks5Command.UdpAssociate))
        {
            throw new SocksProtocolException(
                Socks5Reply.CommandNotSupported,
                "Only SOCKS5 CONNECT and UDP ASSOCIATE are supported.");
        }

        if (command == Socks5Command.Connect && port == 0)
        {
            throw new SocksProtocolException(
                Socks5Reply.ConnectionNotAllowed,
                "A SOCKS5 CONNECT destination port cannot be zero.");
        }

        try
        {
            return new Socks5Request(
                command,
                destination.Address is not null
                    ? SocksDestination.ForAddress(destination.Address, port)
                    : SocksDestination.ForDomain(destination.Domain!, port));
        }
        catch (ArgumentException exception)
        {
            throw new SocksProtocolException(
                Socks5Reply.AddressTypeNotSupported,
                $"Invalid SOCKS5 destination: {exception.Message}");
        }
    }

    public static Socks5UdpDatagram ParseUdpDatagram(ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length < 7 || datagram[0] != 0 || datagram[1] != 0)
        {
            throw new SocksProtocolException(Socks5Reply.GeneralFailure, "Invalid SOCKS5 UDP header.");
        }

        if (datagram[2] != 0)
        {
            throw new SocksProtocolException(
                Socks5Reply.CommandNotSupported,
                "Fragmented SOCKS5 UDP datagrams are not supported.");
        }

        var offset = 4;
        IPAddress? address = null;
        ReadOnlySpan<byte> encodedDomain = default;
        switch ((SocksAddressType)datagram[3])
        {
            case SocksAddressType.IPv4:
                EnsureRemaining(datagram, offset, 4);
                address = new IPAddress(datagram.Slice(offset, 4));
                offset += 4;
                break;
            case SocksAddressType.IPv6:
                EnsureRemaining(datagram, offset, 16);
                address = new IPAddress(datagram.Slice(offset, 16));
                offset += 16;
                break;
            case SocksAddressType.DomainName:
                EnsureRemaining(datagram, offset, 1);
                var length = datagram[offset++];
                if (length == 0)
                {
                    throw new SocksProtocolException(
                        Socks5Reply.AddressTypeNotSupported,
                        "A SOCKS5 UDP domain cannot be empty.");
                }

                EnsureRemaining(datagram, offset, length);
                encodedDomain = datagram.Slice(offset, length);
                offset += length;
                break;
            default:
                throw new SocksProtocolException(
                    Socks5Reply.AddressTypeNotSupported,
                    "Unsupported SOCKS5 UDP address type.");
        }

        EnsureRemaining(datagram, offset, 2);
        var port = BinaryPrimitives.ReadUInt16BigEndian(datagram[offset..]);
        offset += 2;
        if (port == 0)
        {
            throw new SocksProtocolException(
                Socks5Reply.ConnectionNotAllowed,
                "A SOCKS5 UDP destination port cannot be zero.");
        }

        SocksDestination destination;
        try
        {
            destination = address is not null
                ? SocksDestination.ForAddress(address, port)
                : SocksDestination.ForDomain(encodedDomain, port);
        }
        catch (ArgumentException exception)
        {
            throw new SocksProtocolException(
                Socks5Reply.AddressTypeNotSupported,
                $"Invalid SOCKS5 UDP destination: {exception.Message}");
        }

        return new Socks5UdpDatagram(destination, offset);
    }

    public static byte[] BuildUdpDatagram(IPEndPoint remoteEndPoint, ReadOnlySpan<byte> payload)
    {
        ArgumentNullException.ThrowIfNull(remoteEndPoint);
        var address = remoteEndPoint.Address;
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
        {
            throw new ArgumentException("The SOCKS5 UDP response endpoint is invalid.", nameof(remoteEndPoint));
        }

        var addressBytes = address.GetAddressBytes();
        var response = new byte[4 + addressBytes.Length + 2 + payload.Length];
        response[3] = address.AddressFamily == AddressFamily.InterNetwork
            ? (byte)SocksAddressType.IPv4
            : (byte)SocksAddressType.IPv6;
        addressBytes.CopyTo(response, 4);
        BinaryPrimitives.WriteUInt16BigEndian(
            response.AsSpan(4 + addressBytes.Length),
            checked((ushort)remoteEndPoint.Port));
        payload.CopyTo(response.AsSpan(4 + addressBytes.Length + 2));
        return response;
    }

    public static async ValueTask WriteReplyAsync(
        Stream stream,
        Socks5Reply reply,
        EndPoint? boundEndPoint,
        CancellationToken cancellationToken)
    {
        var endpoint = boundEndPoint as IPEndPoint;
        var address = endpoint?.Address ?? IPAddress.Any;
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        var addressBytes = address.GetAddressBytes();
        var addressType = address.AddressFamily == AddressFamily.InterNetworkV6
            ? (byte)SocksAddressType.IPv6
            : (byte)SocksAddressType.IPv4;
        var response = new byte[4 + addressBytes.Length + 2];
        response[0] = Version;
        response[1] = (byte)reply;
        response[2] = 0;
        response[3] = addressType;
        addressBytes.CopyTo(response, 4);
        BinaryPrimitives.WriteUInt16BigEndian(
            response.AsSpan(4 + addressBytes.Length),
            checked((ushort)(endpoint?.Port ?? 0)));
        await stream.WriteAsync(response, cancellationToken).ConfigureAwait(false);
    }

    public static Socks5Reply MapConnectionFailure(Exception exception)
    {
        var socketError = exception switch
        {
            OutboundConnectionException connectionException => connectionException.SocketError,
            SocketException socketException => socketException.SocketErrorCode,
            _ => SocketError.SocketError,
        };

        return socketError switch
        {
            SocketError.NetworkUnreachable or SocketError.NetworkDown => Socks5Reply.NetworkUnreachable,
            SocketError.HostUnreachable or SocketError.HostNotFound or SocketError.NoData => Socks5Reply.HostUnreachable,
            SocketError.ConnectionRefused => Socks5Reply.ConnectionRefused,
            SocketError.TimedOut => Socks5Reply.TtlExpired,
            SocketError.AddressFamilyNotSupported => Socks5Reply.AddressTypeNotSupported,
            SocketError.AccessDenied => Socks5Reply.ConnectionNotAllowed,
            _ => Socks5Reply.GeneralFailure,
        };
    }

    private static async ValueTask<bool> AuthenticateAsync(
        Stream stream,
        IRelayCredentialVerifier credentialVerifier,
        CancellationToken cancellationToken)
    {
        var header = new byte[2];
        await ReadExactlyAsync(stream, header, cancellationToken).ConfigureAwait(false);
        byte[]? username = null;
        byte[]? password = null;
        var authenticated = false;
        try
        {
            if (header[0] != UsernamePasswordVersion || header[1] == 0)
            {
                return await WriteAuthenticationResultAsync(stream, false, cancellationToken).ConfigureAwait(false);
            }

            username = new byte[header[1]];
            await ReadExactlyAsync(stream, username, cancellationToken).ConfigureAwait(false);
            var passwordLength = new byte[1];
            await ReadExactlyAsync(stream, passwordLength, cancellationToken).ConfigureAwait(false);
            if (passwordLength[0] == 0)
            {
                return await WriteAuthenticationResultAsync(stream, false, cancellationToken).ConfigureAwait(false);
            }

            password = new byte[passwordLength[0]];
            await ReadExactlyAsync(stream, password, cancellationToken).ConfigureAwait(false);
            authenticated = credentialVerifier.Verify(username, password);
            return await WriteAuthenticationResultAsync(stream, authenticated, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (username is not null)
            {
                CryptographicOperations.ZeroMemory(username);
            }

            if (password is not null)
            {
                CryptographicOperations.ZeroMemory(password);
            }
        }
    }

    private static async ValueTask<bool> WriteAuthenticationResultAsync(
        Stream stream,
        bool authenticated,
        CancellationToken cancellationToken)
    {
        await stream.WriteAsync(
            new byte[] { UsernamePasswordVersion, authenticated ? (byte)0 : (byte)1 },
            cancellationToken).ConfigureAwait(false);
        return authenticated;
    }

    private static async ValueTask<(IPAddress? Address, byte[]? Domain)> ReadAddressAsync(
        Stream stream,
        int length,
        CancellationToken cancellationToken)
    {
        var bytes = new byte[length];
        await ReadExactlyAsync(stream, bytes, cancellationToken).ConfigureAwait(false);
        return (new IPAddress(bytes), null);
    }

    private static async ValueTask<(IPAddress? Address, byte[]? Domain)> ReadDomainAsync(
        Stream stream,
        CancellationToken cancellationToken)
    {
        var length = new byte[1];
        await ReadExactlyAsync(stream, length, cancellationToken).ConfigureAwait(false);
        if (length[0] == 0)
        {
            throw new SocksProtocolException(
                Socks5Reply.AddressTypeNotSupported,
                "A SOCKS5 domain name cannot be empty.");
        }

        var bytes = new byte[length[0]];
        await ReadExactlyAsync(stream, bytes, cancellationToken).ConfigureAwait(false);
        return (null, bytes);
    }

    private static async ValueTask ReadExactlyAsync(
        Stream stream,
        Memory<byte> buffer,
        CancellationToken cancellationToken)
    {
        try
        {
            await stream.ReadExactlyAsync(buffer, cancellationToken).ConfigureAwait(false);
        }
        catch (EndOfStreamException exception)
        {
            throw new SocksProtocolException(Socks5Reply.GeneralFailure, exception.Message);
        }
    }

    private static void EnsureRemaining(ReadOnlySpan<byte> datagram, int offset, int length)
    {
        if (offset < 0 || length < 0 || offset > datagram.Length - length)
        {
            throw new SocksProtocolException(Socks5Reply.GeneralFailure, "Truncated SOCKS5 UDP datagram.");
        }
    }
}
