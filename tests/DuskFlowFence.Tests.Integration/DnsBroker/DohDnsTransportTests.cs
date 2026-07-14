using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DuskFlowFence.DnsBroker;

namespace DuskFlowFence.Tests.Integration.DnsBroker;

[TestClass]
public sealed class DohDnsTransportTests
{
    [TestMethod]
    public async Task BootstrapBypassesSystemDnsButConfiguredTlsHostAndCertificateRemainMandatory()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var certificate = CreateSelfSignedCertificate("tls-host.test");
        string? observedServerName = null;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync(timeout.Token);
            await using var tls = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
            try
            {
                await tls.AuthenticateAsServerAsync(
                    new SslServerAuthenticationOptions
                    {
                        ServerCertificateSelectionCallback = (_, serverName) =>
                        {
                            observedServerName = serverName;
                            return certificate;
                        },
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        ApplicationProtocols = [SslApplicationProtocol.Http2],
                    },
                    timeout.Token);
            }
            catch (Exception exception) when (exception is AuthenticationException or IOException)
            {
                // Expected: the client rejects the intentionally untrusted certificate.
            }
        }, timeout.Token);

        var endpoint = new DohEndpoint(
            new Uri($"https://uri-host-that-must-not-resolve.invalid:{port}/dns-query"),
            [IPAddress.Loopback],
            "tls-host.test",
            TimeSpan.FromSeconds(2));
        var route = ExternalDnsRoute.Create(
            ExternalDnsEgress.Mobile,
            endpoint,
            new OutboundBinding(IPAddress.Loopback, NetworkInterface.LoopbackInterfaceIndex));
        var query = DnsProtocol.ParseQuery(DnsTestSupport.CreateQuery("www.example.test"), 4096);
        var transport = new DohDnsTransport(new BoundSocketFactory());

        await Assert.ThrowsAsync<DnsTransportException>(async () =>
            await transport.QueryAsync(query, route, timeout.Token));
        await serverTask;

        Assert.AreEqual("tls-host.test", observedServerName);
    }

    private static X509Certificate2 CreateSelfSignedCertificate(string hostName)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            $"CN={hostName}",
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(hostName);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature,
            true));
        return request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-1),
            DateTimeOffset.UtcNow.AddMinutes(5));
    }
}
