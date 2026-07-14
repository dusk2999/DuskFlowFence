using System.Net;
using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;
using DuskFlowFence.Network.Abstractions;
using DuskFlowFence.Service.Observation;
using DuskFlowFence.Service.Runtime;

namespace DuskFlowFence.Tests.Integration.ServiceObservation;

[TestClass]
public sealed class NetworkHealthMonitorTests
{
    [TestMethod]
    public async Task PublicRecoveryNeedsTwoSuccessesButLossIsImmediate()
    {
        var probe = new ScriptedInterfaceProbe();
        var monitor = new NetworkHealthMonitor(probe, CreateConfiguration());
        var inventory = CreateInventory(CreatePhysicalInterface());

        var first = await monitor.MeasureAsync(inventory);
        var second = await monitor.MeasureAsync(inventory);
        var lost = await monitor.MeasureAsync(CreateInventory(
            CreatePhysicalInterface() with
            {
                ConnectivityLevelHint = NetworkConnectivityLevelHint.None,
            }));

        Assert.AreEqual(HealthStatus.Unknown, first["physical"].PublicHealth);
        Assert.AreEqual(HealthStatus.Healthy, second["physical"].PublicHealth);
        Assert.AreEqual(HealthStatus.Unhealthy, lost["physical"].PublicHealth);
        Assert.AreEqual(0, probe.HttpsCalls);
    }

    [TestMethod]
    public async Task DownOrVirtualInterfaceIsNeverActivelyProbed()
    {
        var probe = new ScriptedInterfaceProbe();
        var monitor = new NetworkHealthMonitor(probe, CreateConfiguration());
        var down = CreatePhysicalInterface() with
        {
            StableId = "down",
            LinkState = NetworkLinkState.Down,
        };
        var virtualInterface = CreatePhysicalInterface() with
        {
            StableId = "virtual",
            IsKnownVirtual = true,
            MediaKind = NetworkMediaKind.Virtual,
        };

        var result = await monitor.MeasureAsync(CreateInventory(down, virtualInterface));

        Assert.AreEqual(0, probe.IcmpCalls);
        Assert.AreEqual(0, probe.HttpsCalls);
        Assert.AreEqual(HealthStatus.Unhealthy, result["down"].LinkHealth);
        Assert.AreEqual(HealthStatus.Unknown, result["virtual"].PublicHealth);
    }

    [TestMethod]
    public async Task UnknownHintResetsRecoveryAndCannotReuseEarlierSuccess()
    {
        var probe = new ScriptedInterfaceProbe();
        var monitor = new NetworkHealthMonitor(probe, CreateConfiguration());
        var internet = CreateInventory(CreatePhysicalInterface());
        var unknown = CreateInventory(CreatePhysicalInterface() with
        {
            ConnectivityLevelHint = NetworkConnectivityLevelHint.Unknown,
        });

        var first = await monitor.MeasureAsync(internet);
        var failedRead = await monitor.MeasureAsync(unknown);
        var recoveryOne = await monitor.MeasureAsync(internet);
        var recoveryTwo = await monitor.MeasureAsync(internet);

        Assert.AreEqual(HealthStatus.Unknown, first["physical"].PublicHealth);
        Assert.AreEqual(HealthStatus.Unknown, failedRead["physical"].PublicHealth);
        Assert.AreEqual(HealthStatus.Unknown, recoveryOne["physical"].PublicHealth);
        Assert.AreEqual(HealthStatus.Healthy, recoveryTwo["physical"].PublicHealth);
        Assert.AreEqual(0, probe.HttpsCalls);
    }

    [TestMethod]
    public async Task SettingsAwareMonitorNeverTurnsExternalDohIntoAHealthProbe()
    {
        var probe = new ScriptedInterfaceProbe();
        var settings = new FixedServiceSettings(new DuskFlowFenceSettings
        {
            ExternalDoh = new DohProfile
            {
                DisplayName = "must-not-probe",
                Endpoint = "https://doh.invalid/dns-query",
                TlsHostName = "doh.invalid",
                BootstrapAddresses = ["192.0.2.53"],
            },
        });
        var monitor = new SettingsAwareNetworkHealthMonitor(probe, settings);
        var inventory = CreateInventory(CreatePhysicalInterface());

        _ = await monitor.MeasureAsync(inventory);
        var recovered = await monitor.MeasureAsync(inventory);

        Assert.AreEqual(HealthStatus.Healthy, recovered["physical"].PublicHealth);
        Assert.AreEqual(2, probe.IcmpCalls);
        Assert.AreEqual(0, probe.HttpsCalls);
    }

    private static NetworkProbeConfiguration CreateConfiguration()
    {
        return new NetworkProbeConfiguration(
            new Uri("http://172.16.206.150/cas/login.action", UriKind.Absolute),
            TimeSpan.FromSeconds(1));
    }

    private static NetworkInventorySnapshot CreateInventory(
        params NetworkInterfaceSnapshot[] interfaces)
    {
        return new NetworkInventorySnapshot(
            DateTimeOffset.UtcNow,
            [.. interfaces]);
    }

    private static NetworkInterfaceSnapshot CreatePhysicalInterface()
    {
        return new NetworkInterfaceSnapshot
        {
            StableId = "physical",
            InterfaceGuid = Guid.NewGuid(),
            InterfaceLuid = 42,
            Ipv4Index = 42,
            Ipv6Index = 42,
            FriendlyName = "Ethernet",
            Description = "Physical test adapter",
            MediaKind = NetworkMediaKind.WiredEthernet,
            LinkState = NetworkLinkState.Up,
            ConnectivityLevelHint = NetworkConnectivityLevelHint.InternetAccess,
            UnicastAddresses =
            [
                new NetworkAddressSnapshot(
                    IPAddress.Parse("192.0.2.20"),
                    24,
                    true,
                    false),
            ],
            ObservedAt = DateTimeOffset.UtcNow,
        };
    }

    private sealed class ScriptedInterfaceProbe : IInterfaceProbe
    {
        private int _icmpCalls;
        private int _httpsCalls;

        public int IcmpCalls => Volatile.Read(ref _icmpCalls);

        public int HttpsCalls => Volatile.Read(ref _httpsCalls);

        public ValueTask<InterfaceProbeResult> ProbeIcmpAsync(
            IcmpProbeRequest request,
            CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _icmpCalls);
            return ValueTask.FromResult(new InterfaceProbeResult(
                InterfaceProbeOutcome.Succeeded,
                TimeSpan.FromMilliseconds(1),
                request.Target));
        }

        public ValueTask<InterfaceProbeResult> ProbeHttpsAsync(
            HttpsProbeRequest request,
            CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _httpsCalls);
            return ValueTask.FromException<InterfaceProbeResult>(
                new AssertFailedException("Public health must not issue HTTPS probes."));
        }
    }

    private sealed class FixedServiceSettings(DuskFlowFenceSettings settings)
        : IServiceSettings
    {
        public SettingsSnapshot Current { get; } = new(
            1,
            settings,
            new SettingsValidationResult([]));

        public ValueTask InitializeAsync(CancellationToken cancellationToken = default)
        {
            return ValueTask.CompletedTask;
        }

        public SettingsValidationResult Validate(
            DuskFlowFenceSettings candidate,
            bool requireProtectionReady)
        {
            return new SettingsValidationResult([]);
        }

        public ValueTask<SettingsSaveResult> SaveAsync(
            long expectedRevision,
            DuskFlowFenceSettings candidate,
            CancellationToken cancellationToken = default)
        {
            throw new NotSupportedException();
        }
    }
}
