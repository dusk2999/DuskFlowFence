using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using DuskFlowFence.DnsBroker;

namespace DuskFlowFence.Tests.Integration.DnsBroker;

[TestClass]
public sealed class DnsBrokerConfigurationTests
{
    [TestMethod]
    public void CommandLineAcceptsOnlyRestrictedSessionFilePath()
    {
        var parsed = DnsBrokerCommandLine.Parse(["--session-config", "session.json"]);

        Assert.AreEqual("session.json", parsed.SessionConfigurationPath);
        Assert.ThrowsExactly<DnsBrokerCommandLineException>(() =>
            DnsBrokerCommandLine.Parse(["--doh", "https://resolver.test/dns-query"]));
        Assert.ThrowsExactly<DnsBrokerCommandLineException>(() =>
            DnsBrokerCommandLine.Parse(["--session-config", "session.json", "secret"]));
    }

    [TestMethod]
    public void DohConfigurationCannotDisableCertificateValidationOrBootstrap()
    {
        var insecure = new DohConfigurationDocument
        {
            Uri = "https://resolver.test/dns-query",
            BootstrapAddresses = ["127.0.0.1"],
            TlsHostName = "resolver.test",
            CertificateValidationRequired = false,
        };
        var noBootstrap = new DohConfigurationDocument
        {
            Uri = "https://resolver.test/dns-query",
            BootstrapAddresses = [],
            TlsHostName = "resolver.test",
        };

        Assert.ThrowsExactly<SessionConfigurationException>(insecure.ToEndpoint);
        Assert.ThrowsExactly<SessionConfigurationException>(noBootstrap.ToEndpoint);
    }

    [TestMethod]
    public void PolicyGenerationCannotMoveBackwardOrRepeat()
    {
        using var engine = new DnsBrokerEngine(
            DnsTestSupport.CreatePolicy(generation: 5),
            new StubCampusTransport(),
            new StubExternalTransport());

        Assert.ThrowsExactly<InvalidOperationException>(() =>
            engine.UpdatePolicy(DnsTestSupport.CreatePolicy(generation: 5)));
        Assert.ThrowsExactly<InvalidOperationException>(() =>
            engine.UpdatePolicy(DnsTestSupport.CreatePolicy(generation: 4)));
    }

    [TestMethod]
    public void MobileDohCannotReuseCampusInterfaceButCampusOverrideCan()
    {
        var campus = DnsTestSupport.CreateCampusRoute();

        Assert.ThrowsExactly<ArgumentException>(() =>
            DnsTestSupport.CreatePolicy(
                campusRoute: campus,
                externalRoute: DnsTestSupport.CreateExternalRoute(ExternalDnsEgress.Mobile)));
        var campusOverride = DnsTestSupport.CreatePolicy(
            campusRoute: campus,
            externalRoute: DnsTestSupport.CreateExternalRoute(ExternalDnsEgress.CampusOverride));

        Assert.AreEqual(ExternalDnsEgress.CampusOverride, campusOverride.ExternalRoute.Egress);
    }

    [TestMethod]
    public async Task RestrictedAclSessionConfigurationLoadsWithoutCommandLineSecrets()
    {
        var path = Path.Combine(Path.GetTempPath(), $"duskflowfence-dns-{Guid.NewGuid():N}.json");
        try
        {
            var document = new SessionConfigurationDocument
            {
                SchemaVersion = 1,
                Listen = new ListenerConfigurationDocument { Port = 0 },
                Policy = new PolicyConfigurationDocument
                {
                    Generation = 7,
                    ExternalDns = new ExternalDnsConfigurationDocument { Egress = "Disabled" },
                },
            };
            await File.WriteAllTextAsync(path, JsonSerializer.Serialize(document));
            RestrictToCurrentUserAndSystem(path);

            var loaded = await SessionConfigurationLoader.LoadAsync(path);

            Assert.AreEqual(7L, loaded.Policy.Generation);
            Assert.AreEqual(0, loaded.ServerOptions.Port);
            Assert.IsFalse(loaded.Policy.ExternalRoute.IsEnabled);
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static void RestrictToCurrentUserAndSystem(string path)
    {
        var currentUser = WindowsIdentity.GetCurrent().User ??
            throw new InvalidOperationException("Test process has no user SID.");
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            currentUser,
            FileSystemRights.FullControl,
            AccessControlType.Allow));
        if (!currentUser.Equals(system))
        {
            security.AddAccessRule(new FileSystemAccessRule(
                system,
                FileSystemRights.FullControl,
                AccessControlType.Allow));
        }

        FileSystemAclExtensions.SetAccessControl(new FileInfo(path), security);
    }
}
