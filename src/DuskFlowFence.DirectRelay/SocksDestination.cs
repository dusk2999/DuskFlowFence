using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace DuskFlowFence.DirectRelay;

public enum SocksAddressType : byte
{
    IPv4 = 0x01,
    DomainName = 0x03,
    IPv6 = 0x04,
}

public sealed record SocksDestination
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    private SocksDestination(SocksAddressType addressType, IPAddress? address, string? host, int port)
    {
        AddressType = addressType;
        Address = address;
        Host = host;
        Port = port;
    }

    public SocksAddressType AddressType { get; }

    public IPAddress? Address { get; }

    public string? Host { get; }

    public int Port { get; }

    public static SocksDestination ForAddress(IPAddress address, int port)
    {
        ArgumentNullException.ThrowIfNull(address);
        ValidatePort(port);

        var addressType = address.AddressFamily switch
        {
            AddressFamily.InterNetwork => SocksAddressType.IPv4,
            AddressFamily.InterNetworkV6 => SocksAddressType.IPv6,
            _ => throw new ArgumentException("Only IPv4 and IPv6 destinations are supported.", nameof(address)),
        };

        return new SocksDestination(addressType, address, null, port);
    }

    public static SocksDestination ForDomain(ReadOnlySpan<byte> encodedHost, int port)
    {
        ValidatePort(port);
        if (encodedHost.IsEmpty)
        {
            throw new ArgumentException("A SOCKS domain name cannot be empty.", nameof(encodedHost));
        }

        string unicodeHost;
        try
        {
            unicodeHost = StrictUtf8.GetString(encodedHost);
        }
        catch (DecoderFallbackException exception)
        {
            throw new ArgumentException("The SOCKS domain name is not valid UTF-8.", nameof(encodedHost), exception);
        }

        if (unicodeHost.Any(static character => char.IsControl(character) || char.IsWhiteSpace(character)))
        {
            throw new ArgumentException("The SOCKS domain name contains invalid characters.", nameof(encodedHost));
        }

        string asciiHost;
        try
        {
            asciiHost = new IdnMapping().GetAscii(unicodeHost.TrimEnd('.'));
        }
        catch (ArgumentException exception)
        {
            throw new ArgumentException("The SOCKS domain name is invalid.", nameof(encodedHost), exception);
        }

        if (asciiHost.Length is 0 or > 253)
        {
            throw new ArgumentException("The SOCKS domain name has an invalid length.", nameof(encodedHost));
        }

        return new SocksDestination(SocksAddressType.DomainName, null, asciiHost, port);
    }

    private static void ValidatePort(int port)
    {
        if (port is < IPEndPoint.MinPort or > IPEndPoint.MaxPort)
        {
            throw new ArgumentOutOfRangeException(nameof(port));
        }
    }
}
