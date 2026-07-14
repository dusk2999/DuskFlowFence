using DuskFlowFence.Maintenance;
using DuskFlowFence.Network.Abstractions.Dns;
using DuskFlowFence.Recovery.Windows;

namespace DuskFlowFence.Tests.Integration.Maintenance;

[TestClass]
public sealed class WindowsDnsCheckpointRestorerTests
{
    [TestMethod]
    public async Task ExternalDnsModificationIsPreservedAndCheckpointIsNotDeleted()
    {
        var interfaceGuid = Guid.NewGuid();
        var platform = new FakeDnsPlatform(interfaceGuid);
        var store = new FakeDnsStore();
        var coordinator = new DnsSettingsTransactionCoordinator(platform, store);
        var applied = await coordinator.ApplyLoopbackAsync([interfaceGuid]);
        platform.SetIpv4(platform.Ipv4 with
        {
            NameServer = "192.0.2.53",
            ProfileNameServer = "192.0.2.53",
        });
        store.Checkpoint = applied;
        var restorer = new WindowsDnsCheckpointRestorer(store, platform);

        var result = await restorer.RestoreAsync();

        Assert.IsTrue(result.HasConflict);
        Assert.IsFalse(store.DeleteCalled);
        Assert.IsNotNull(store.Checkpoint);
        Assert.AreEqual(DnsTransactionPhase.Conflict, store.Checkpoint.Phase);
        Assert.AreEqual("192.0.2.53", platform.Ipv4.NameServer);
    }

    private static DnsInterfaceFamilySettingsSnapshot Family(
        DnsAddressFamily family) =>
        new()
        {
            AddressFamily = family,
            ApiVersion = DnsInterfaceSettingsApiVersion.Version4,
            ReturnedFlags = family == DnsAddressFamily.Ipv6 ? 1UL : 0UL,
            Domain = "campus.example",
            NameServer = string.Empty,
            RegistrationEnabled = 1,
            RegisterAdapterName = 0,
            EnableLlmnr = 1,
            QueryAdapterName = 1,
            ProfileNameServer = string.Empty,
            DisableUnconstrainedQueries = 0,
            EncryptedDnsAdapterFlags = 0,
        };

    private sealed class FakeDnsPlatform : IDnsSettingsPlatform
    {
        private DnsInterfaceSettingsSnapshot _snapshot;

        internal FakeDnsPlatform(Guid interfaceGuid)
        {
            _snapshot = new DnsInterfaceSettingsSnapshot
            {
                InterfaceGuid = interfaceGuid,
                Ipv4 = Family(DnsAddressFamily.Ipv4),
                Ipv6 = Family(DnsAddressFamily.Ipv6),
                CapturedAt = DateTimeOffset.UtcNow,
            };
        }

        internal DnsInterfaceFamilySettingsSnapshot Ipv4 => _snapshot.Ipv4;

        internal void SetIpv4(DnsInterfaceFamilySettingsSnapshot value)
        {
            _snapshot = _snapshot with { Ipv4 = value };
        }

        public ValueTask<DnsInterfaceSettingsSnapshot> CaptureAsync(
            Guid interfaceGuid,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Assert.AreEqual(_snapshot.InterfaceGuid, interfaceGuid);
            return ValueTask.FromResult(_snapshot with
            {
                CapturedAt = DateTimeOffset.UtcNow,
            });
        }

        public ValueTask WriteManagedSettingsAsync(
            Guid interfaceGuid,
            DnsInterfaceFamilySettingsSnapshot settings,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var current = _snapshot.GetFamily(settings.AddressFamily);
            var updated = current with
            {
                NameServer = settings.NameServer,
                ProfileNameServer = settings.ProfileNameServer,
                ServerProperties = settings.ServerProperties,
                ProfileServerProperties = settings.ProfileServerProperties,
            };
            _snapshot = settings.AddressFamily == DnsAddressFamily.Ipv4
                ? _snapshot with { Ipv4 = updated }
                : _snapshot with { Ipv6 = updated };
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FakeDnsStore : IDnsTransactionCheckpointStore
    {
        internal DnsTransactionCheckpoint? Checkpoint { get; set; }

        internal bool DeleteCalled { get; private set; }

        public ValueTask<DnsTransactionCheckpoint?> LoadAsync(
            CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Checkpoint);

        public ValueTask PersistAsync(
            DnsTransactionCheckpoint checkpoint,
            CancellationToken cancellationToken = default)
        {
            Checkpoint = checkpoint;
            return ValueTask.CompletedTask;
        }

        public ValueTask DeleteRestoredAsync(
            Guid transactionId,
            ulong expectedRevision,
            CancellationToken cancellationToken = default)
        {
            DeleteCalled = true;
            Checkpoint = null;
            return ValueTask.CompletedTask;
        }
    }
}
