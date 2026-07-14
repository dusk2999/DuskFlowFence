using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace DuskFlowFence.DnsBroker;

public sealed class DohDnsTransport : IExternalDnsTransport
{
    private const int MaximumResponseLength = DnsProtocol.MaximumWireMessageLength;
    private readonly IBoundSocketFactory _socketFactory;

    public DohDnsTransport(IBoundSocketFactory socketFactory)
    {
        _socketFactory = socketFactory ?? throw new ArgumentNullException(nameof(socketFactory));
    }

    public async ValueTask<byte[]> QueryAsync(
        DnsQuery query,
        ExternalDnsRoute route,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(route);
        if (!route.IsEnabled || route.Endpoint is null || route.Binding is null)
        {
            throw new DnsTransportException("External DNS is blocked by the current policy.");
        }

        var endpoint = route.Endpoint;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(endpoint.Timeout);

        using var handler = CreateHandler(endpoint, route.Binding);
        using var client = new HttpClient(handler, disposeHandler: false)
        {
            Timeout = Timeout.InfiniteTimeSpan,
        };
        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint.Uri)
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = new ByteArrayContent(query.WireMessage.ToArray()),
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));

        try
        {
            using var response = await client.SendAsync(
                    request,
                    HttpCompletionOption.ResponseHeadersRead,
                    timeout.Token)
                .ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw new DnsTransportException($"DoH endpoint returned HTTP {(int)response.StatusCode}.");
            }

            var mediaType = response.Content.Headers.ContentType?.MediaType;
            if (!string.Equals(mediaType, "application/dns-message", StringComparison.OrdinalIgnoreCase))
            {
                throw new DnsTransportException("DoH endpoint returned an unexpected content type.");
            }

            if (response.Content.Headers.ContentLength is > MaximumResponseLength)
            {
                throw new DnsTransportException("DoH response exceeds the DNS wire-message limit.");
            }

            await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token).ConfigureAwait(false);
            return await ReadBoundedAsync(stream, timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException exception)
        {
            throw new DnsTransportException("DoH query timed out.", exception);
        }
        catch (Exception exception) when (
            exception is HttpRequestException or IOException or AuthenticationException or SocketException)
        {
            throw new DnsTransportException("DoH query failed without plaintext fallback.", exception);
        }
    }

    private SocketsHttpHandler CreateHandler(DohEndpoint endpoint, OutboundBinding binding)
    {
        return new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = endpoint.Timeout,
            EnableMultipleHttp2Connections = true,
            PooledConnectionLifetime = TimeSpan.Zero,
            ConnectCallback = async (_, cancellationToken) =>
                await ConnectTlsBootstrapAsync(endpoint, binding, cancellationToken).ConfigureAwait(false),
        };
    }

    private async ValueTask<Stream> ConnectTlsBootstrapAsync(
        DohEndpoint endpoint,
        OutboundBinding binding,
        CancellationToken cancellationToken)
    {
        Exception? lastFailure = null;
        var port = endpoint.Uri.IsDefaultPort ? 443 : endpoint.Uri.Port;
        foreach (var address in endpoint.BootstrapAddresses.Where(address =>
                     address.AddressFamily == binding.SourceAddress.AddressFamily))
        {
            cancellationToken.ThrowIfCancellationRequested();
            Socket? socket = null;
            SslStream? tlsStream = null;
            try
            {
                socket = _socketFactory.CreateBoundSocket(binding, SocketType.Stream, ProtocolType.Tcp);
                await socket.ConnectAsync(new IPEndPoint(address, port), cancellationToken).ConfigureAwait(false);
                var networkStream = new NetworkStream(socket, ownsSocket: true);
                socket = null;
                tlsStream = new SslStream(networkStream, leaveInnerStreamOpen: false);
                await tlsStream.AuthenticateAsClientAsync(
                        CreateTlsOptions(endpoint.TlsHostName),
                        cancellationToken)
                    .ConfigureAwait(false);
                var authenticatedStream = tlsStream;
                tlsStream = null;
                return authenticatedStream;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                socket?.Dispose();
                if (tlsStream is not null)
                {
                    await tlsStream.DisposeAsync().ConfigureAwait(false);
                }

                throw;
            }
            catch (Exception exception) when (
                exception is SocketException or IOException or AuthenticationException or DnsTransportException)
            {
                socket?.Dispose();
                if (tlsStream is not null)
                {
                    await tlsStream.DisposeAsync().ConfigureAwait(false);
                }

                lastFailure = exception;
            }
        }

        throw new DnsTransportException(
            "No bootstrap address could be reached through the bound DNS egress.",
            lastFailure ?? new InvalidOperationException("No bootstrap address matched the binding address family."));
    }

    private static SslClientAuthenticationOptions CreateTlsOptions(string tlsHostName)
    {
        return new SslClientAuthenticationOptions
        {
            TargetHost = tlsHostName,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            ApplicationProtocols = [SslApplicationProtocol.Http2],
            // Online AIA/CRL retrieval would create sockets outside the bound DoH path.
            CertificateChainPolicy = new X509ChainPolicy
            {
                DisableCertificateDownloads = true,
                RevocationMode = X509RevocationMode.NoCheck,
                VerificationFlags = X509VerificationFlags.NoFlag,
            },
            RemoteCertificateValidationCallback = static (_, _, _, errors) =>
                errors == SslPolicyErrors.None,
        };
    }

    private static async ValueTask<byte[]> ReadBoundedAsync(
        Stream stream,
        CancellationToken cancellationToken)
    {
        using var output = new MemoryStream();
        var buffer = new byte[4096];
        while (true)
        {
            var read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            if (output.Length + read > MaximumResponseLength)
            {
                throw new DnsTransportException("DoH response exceeds the DNS wire-message limit.");
            }

            output.Write(buffer, 0, read);
        }

        if (output.Length < DnsProtocol.HeaderLength)
        {
            throw new DnsTransportException("DoH response is shorter than a DNS header.");
        }

        return output.ToArray();
    }
}
