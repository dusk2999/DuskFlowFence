using DuskFlowFence.Configuration;

namespace DuskFlowFence.Tests.Unit.Configuration;

[TestClass]
public sealed class SettingsTests
{
    [TestMethod]
    public void DefaultsAreSafeButRequireDohBeforeProtection()
    {
        var settings = new DuskFlowFenceSettings();

        Assert.IsTrue(SettingsValidator.Validate(settings, requireProtectionReady: false).IsValid);
        var protection = SettingsValidator.Validate(settings, requireProtectionReady: true);
        Assert.IsFalse(protection.IsValid);
        Assert.IsTrue(protection.Issues.Any(issue => issue.Code == "settings.doh.required"));
        CollectionAssert.Contains(settings.CampusSsids, "aygxy");
        Assert.AreEqual(
            DuskFlowFenceSettings.DefaultCampusProbe,
            settings.CampusProbeUri);
    }

    [TestMethod]
    public void DohRequiresHttpsMatchingTlsHostAndPinnedBootstrap()
    {
        var valid = new DuskFlowFenceSettings
        {
            ExternalDoh = new DohProfile
            {
                DisplayName = "Example",
                Endpoint = "https://dns.example.test/dns-query",
                TlsHostName = "dns.example.test",
                BootstrapAddresses = ["203.0.113.10", "2001:db8::10"],
            },
        };

        Assert.IsTrue(SettingsValidator.Validate(valid, requireProtectionReady: true).IsValid);
        Assert.IsFalse(SettingsValidator.Validate(
            valid with
            {
                ExternalDoh = valid.ExternalDoh! with
                {
                    Endpoint = "http://dns.example.test/dns-query",
                },
            },
            requireProtectionReady: true).IsValid);
        Assert.IsFalse(SettingsValidator.Validate(
            valid with
            {
                ExternalDoh = valid.ExternalDoh! with
                {
                    TlsHostName = "other.example.test",
                },
            },
            requireProtectionReady: true).IsValid);
    }

    [TestMethod]
    public void AdditionalDohAddressesRequireUniqueNonLoopbackLiterals()
    {
        var valid = new DuskFlowFenceSettings
        {
            AdditionalDohAddresses = ["203.0.113.53", "2001:db8::53"],
        };

        Assert.IsTrue(SettingsValidator.Validate(valid, requireProtectionReady: false).IsValid);
        Assert.IsFalse(SettingsValidator.Validate(
            valid with { AdditionalDohAddresses = ["127.0.0.1"] },
            requireProtectionReady: false).IsValid);
        Assert.IsFalse(SettingsValidator.Validate(
            valid with { AdditionalDohAddresses = ["203.0.113.53", "203.0.113.53"] },
            requireProtectionReady: false).IsValid);
    }

    [TestMethod]
    public void CampusIpv4CidrsMustBeCanonicalNetworkPrefixes()
    {
        var valid = new DuskFlowFenceSettings
        {
            CampusIpv4Cidrs = ["172.16.206.0/24", "10.0.0.8/32"],
        };

        Assert.IsTrue(SettingsValidator.Validate(
            valid,
            requireProtectionReady: false).IsValid);
        var invalid = SettingsValidator.Validate(
            valid with { CampusIpv4Cidrs = ["172.16.206.150/24"] },
            requireProtectionReady: false);
        Assert.IsFalse(invalid.IsValid);
        Assert.IsTrue(invalid.Issues.Any(static issue =>
            issue.Code == "settings.campus-cidr.invalid"));
    }

    [TestMethod]
    public async Task AtomicStoreRoundTripsAndRejectsUnknownFields()
    {
        var directory = Path.Combine(Path.GetTempPath(), $"DuskFlowFence-Settings-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        try
        {
            var path = Path.Combine(directory, "settings.json");
            await using var store = new AtomicSettingsStore(path);
            var settings = new DuskFlowFenceSettings
            {
                CampusSsids = ["aygxy", "campus-secondary"],
                PromptCooldownSeconds = 5,
            };

            await store.SaveAsync(settings);
            var restored = await store.LoadAsync();
            CollectionAssert.AreEqual(settings.CampusSsids, restored.CampusSsids);
            Assert.AreEqual(5, restored.PromptCooldownSeconds);

            await File.WriteAllTextAsync(
                path,
                "{\"schemaVersion\":1,\"unexpected\":true}");
            await Assert.ThrowsExactlyAsync<SettingsStoreException>(async () =>
            {
                _ = await store.LoadAsync();
            });
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [TestMethod]
    public void DetailedDiagnosticsMustExpireWithinThirtyMinutes()
    {
        var time = new ManualTimeProvider();
        var valid = new DuskFlowFenceSettings
        {
            DiagnosticLogLevel = DiagnosticLogLevel.Detailed,
            DetailedDiagnosticsExpiresAt = time.GetUtcNow().AddMinutes(30),
        };

        Assert.IsTrue(SettingsValidator.Validate(
            valid,
            requireProtectionReady: false,
            time).IsValid);
        Assert.IsFalse(SettingsValidator.Validate(
            valid with
            {
                DetailedDiagnosticsExpiresAt = time.GetUtcNow().AddMinutes(31),
            },
            requireProtectionReady: false,
            time).IsValid);
        time.Advance(TimeSpan.FromMinutes(31));
        Assert.AreEqual(
            DiagnosticLogLevel.Normal,
            valid.GetEffectiveDiagnosticLogLevel(time.GetUtcNow()));
    }

    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 7, 13, 0, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan duration)
        {
            _now += duration;
        }
    }
}
