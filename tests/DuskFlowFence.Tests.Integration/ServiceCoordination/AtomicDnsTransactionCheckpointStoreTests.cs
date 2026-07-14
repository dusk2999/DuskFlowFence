using System.Collections.Immutable;
using DuskFlowFence.Network.Abstractions.Dns;
using DuskFlowFence.Recovery;
using DuskFlowFence.Recovery.Windows;

namespace DuskFlowFence.Tests.Integration.ServiceCoordination;

[TestClass]
public sealed class AtomicDnsTransactionCheckpointStoreTests
{
    private string _directory = null!;
    private string _path = null!;

    [TestInitialize]
    public void Initialize()
    {
        _directory = Path.Combine(
            Path.GetTempPath(),
            "DuskFlowFence.Tests",
            Guid.NewGuid().ToString("N"));
        _path = Path.Combine(_directory, "dns-checkpoint.json");
    }

    [TestCleanup]
    public void Cleanup()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [TestMethod]
    public async Task PersistsAndLoadsCompleteCheckpointThroughProtectorAndAclValidator()
    {
        var security = new RecordingFileSecurity();
        await using var store = new AtomicDnsTransactionCheckpointStore(
            _path,
            security,
            security);
        var expected = CreateCheckpoint();

        await store.PersistAsync(expected);
        var actual = await store.LoadAsync();

        Assert.HasCount(1, security.ProtectedPaths);
        Assert.IsGreaterThanOrEqualTo(
            lowerBound: 2,
            value: security.ValidatedPaths.Count);
        Assert.IsNotNull(actual);
        Assert.AreEqual(expected.TransactionId, actual.TransactionId);
        Assert.AreEqual(expected.Revision, actual.Revision);
        Assert.AreEqual(expected.Phase, actual.Phase);
        Assert.AreEqual(expected.Interfaces[0].InterfaceGuid,
            actual.Interfaces[0].InterfaceGuid);
        Assert.AreEqual(
            expected.Interfaces[0].Ipv4.Baseline.NameServer,
            actual.Interfaces[0].Ipv4.Baseline.NameServer);
    }

    [TestMethod]
    public async Task RejectsUnknownTamperedJsonField()
    {
        var security = new RecordingFileSecurity();
        await using var store = new AtomicDnsTransactionCheckpointStore(
            _path,
            security,
            security);
        await store.PersistAsync(CreateCheckpoint());
        var json = await File.ReadAllTextAsync(_path);
        await File.WriteAllTextAsync(
            _path,
            json.Replace("{", "{\"unexpected\":true,", StringComparison.Ordinal));

        await Assert.ThrowsExactlyAsync<DnsCheckpointStoreException>(async () =>
        {
            _ = await store.LoadAsync();
        });
    }

    [TestMethod]
    public async Task RefusesCheckpointWhenAclValidatorRejectsFile()
    {
        var writerSecurity = new RecordingFileSecurity();
        await using (var writer = new AtomicDnsTransactionCheckpointStore(
                         _path,
                         writerSecurity,
                         writerSecurity))
        {
            await writer.PersistAsync(CreateCheckpoint());
        }

        var rejectingSecurity = new RecordingFileSecurity { RejectValidation = true };
        await using var reader = new AtomicDnsTransactionCheckpointStore(
            _path,
            rejectingSecurity,
            rejectingSecurity);
        await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(async () =>
        {
            _ = await reader.LoadAsync();
        });
    }

    private static DnsTransactionCheckpoint CreateCheckpoint()
    {
        var timestamp = DateTimeOffset.UtcNow;
        var ipv4 = Family(DnsAddressFamily.Ipv4, "8.8.8.8", "127.0.0.1");
        var ipv6 = Family(DnsAddressFamily.Ipv6, "2001:4860:4860::8888", "::1");
        return new DnsTransactionCheckpoint
        {
            SchemaVersion = DnsTransactionCheckpoint.CurrentSchemaVersion,
            TransactionId = Guid.NewGuid(),
            Revision = 7,
            Phase = DnsTransactionPhase.Applied,
            CreatedAt = timestamp,
            UpdatedAt = timestamp,
            Interfaces =
            [
                new DnsManagedInterfaceCheckpoint
                {
                    InterfaceGuid = Guid.NewGuid(),
                    Ipv4 = ipv4,
                    Ipv6 = ipv6,
                },
            ],
        };
    }

    private static DnsManagedFamilyCheckpoint Family(
        DnsAddressFamily family,
        string baselineServer,
        string appliedServer)
    {
        var baseline = new DnsInterfaceFamilySettingsSnapshot
        {
            AddressFamily = family,
            ApiVersion = DnsInterfaceSettingsApiVersion.Version4,
            ReturnedFlags = 0,
            NameServer = baselineServer,
            RegistrationEnabled = 1,
            RegisterAdapterName = 1,
            EnableLlmnr = 1,
            QueryAdapterName = 1,
            DisableUnconstrainedQueries = 0,
        };
        var applied = baseline with
        {
            NameServer = appliedServer,
            ProfileNameServer = appliedServer,
        };
        return new DnsManagedFamilyCheckpoint
        {
            Baseline = baseline,
            IntendedApplied = applied,
            Applied = applied,
            Current = applied,
            Status = DnsFamilyMutationStatus.Applied,
            OutcomeCode = "dns-applied",
        };
    }

    private sealed class RecordingFileSecurity :
        IJournalFileProtector,
        IProtectedFileAccessValidator
    {
        public List<string> ProtectedPaths { get; } = [];

        public List<string> ValidatedPaths { get; } = [];

        public bool RejectValidation { get; init; }

        public void Protect(string path) => ProtectedPaths.Add(path);

        public void Validate(string path)
        {
            ValidatedPaths.Add(path);
            if (RejectValidation)
            {
                throw new UnauthorizedAccessException("test ACL rejection");
            }
        }
    }
}
