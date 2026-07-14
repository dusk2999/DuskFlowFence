using System.Collections.Immutable;
using System.Text.Json;
using System.Text.Json.Serialization;
using DuskFlowFence.Network.Abstractions.Dns;

namespace DuskFlowFence.Tests.Unit.Network;

[TestClass]
public sealed class DnsSettingsTransactionTests
{
    [TestMethod]
    public async Task ApplyPersistsMutationStartBeforeEachFamilyWrite()
    {
        var first = Guid.NewGuid();
        var second = Guid.NewGuid();
        var platform = new FakeDnsSettingsPlatform(first, second);
        var sink = new RecordingCheckpointSink();
        platform.BeforeWrite = (interfaceGuid, family) =>
        {
            var persisted = sink.Checkpoints[^1];
            Assert.AreEqual(DnsTransactionPhase.Applying, persisted.Phase);
            Assert.AreEqual(
                DnsFamilyMutationStatus.MutationStarted,
                persisted.Interfaces.Single(item => item.InterfaceGuid == interfaceGuid)
                    .GetFamily(family).Status);
        };
        var coordinator = new DnsSettingsTransactionCoordinator(platform, sink);

        var result = await coordinator.ApplyLoopbackAsync([first, second]);

        Assert.AreEqual(DnsTransactionPhase.Applied, result.Phase);
        Assert.AreEqual(4, platform.WriteCount);
        Assert.IsTrue(DnsLoopbackSettings.IsApplied(platform.Get(first).Ipv4));
        Assert.IsTrue(DnsLoopbackSettings.IsApplied(platform.Get(first).Ipv6));
        Assert.IsTrue(DnsLoopbackSettings.IsApplied(platform.Get(second).Ipv4));
        Assert.IsTrue(DnsLoopbackSettings.IsApplied(platform.Get(second).Ipv6));
        Assert.AreEqual(0UL, sink.Checkpoints[0].Revision);
        Assert.AreEqual(DnsTransactionPhase.BaselineCaptured, sink.Checkpoints[0].Phase);
    }

    [TestMethod]
    public async Task CheckpointFailureBeforeMutationPreventsAllWrites()
    {
        var interfaceGuid = Guid.NewGuid();
        var platform = new FakeDnsSettingsPlatform(interfaceGuid);
        var sink = new RecordingCheckpointSink { FailOnWrite = 1 };
        var coordinator = new DnsSettingsTransactionCoordinator(platform, sink);

        await Assert.ThrowsExactlyAsync<IOException>(async () =>
        {
            await coordinator.ApplyLoopbackAsync([interfaceGuid]);
        });

        Assert.AreEqual(0, platform.WriteCount);
        Assert.IsTrue(DnsManagedFamilySettingsComparer.Instance.Equals(
            platform.Get(interfaceGuid).Ipv4,
            CreateFamily(DnsAddressFamily.Ipv4)));
    }

    [TestMethod]
    public async Task PartialApplyFailureCompensatesEveryStartedFamilyInReverse()
    {
        var interfaceGuid = Guid.NewGuid();
        var platform = new FakeDnsSettingsPlatform(interfaceGuid)
        {
            FailAfterMutationOnWrite = 2,
        };
        var sink = new RecordingCheckpointSink();
        var coordinator = new DnsSettingsTransactionCoordinator(platform, sink);

        var exception = await Assert.ThrowsExactlyAsync<DnsTransactionException>(async () =>
        {
            await coordinator.ApplyLoopbackAsync([interfaceGuid]);
        });

        Assert.AreEqual(
            "dns-apply-failed-compensated",
            exception.Code);
        Assert.AreEqual(DnsTransactionPhase.Compensated, exception.Checkpoint.Phase);
        Assert.IsTrue(DnsManagedFamilySettingsComparer.Instance.Equals(
            platform.Get(interfaceGuid).Ipv4,
            CreateFamily(DnsAddressFamily.Ipv4)));
        Assert.IsTrue(DnsManagedFamilySettingsComparer.Instance.Equals(
            platform.Get(interfaceGuid).Ipv6,
            CreateFamily(DnsAddressFamily.Ipv6)));
        CollectionAssert.AreEqual(
            new[]
            {
                DnsAddressFamily.Ipv4,
                DnsAddressFamily.Ipv6,
                DnsAddressFamily.Ipv6,
                DnsAddressFamily.Ipv4,
            },
            platform.Writes.Select(static item => item.Family).ToArray());
    }

    [TestMethod]
    public async Task RestoreUsesThreeWayMergeAndIsIdempotent()
    {
        var interfaceGuid = Guid.NewGuid();
        var platform = new FakeDnsSettingsPlatform(interfaceGuid);
        var sink = new RecordingCheckpointSink();
        var coordinator = new DnsSettingsTransactionCoordinator(platform, sink);
        var applied = await coordinator.ApplyLoopbackAsync([interfaceGuid]);

        var serializerOptions = new JsonSerializerOptions
        {
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        };
        var serialized = JsonSerializer.Serialize(applied, serializerOptions);
        applied = JsonSerializer.Deserialize<DnsTransactionCheckpoint>(
            serialized,
            serializerOptions)!;

        var restored = await coordinator.RestoreAsync(applied);
        var restoredAgain = await coordinator.RestoreAsync(restored);

        Assert.AreEqual(DnsTransactionPhase.Restored, restored.Phase);
        Assert.AreEqual(DnsTransactionPhase.Restored, restoredAgain.Phase);
        Assert.AreEqual(
            DnsFamilyMutationStatus.NoAction,
            restoredAgain.Interfaces[0].Ipv4.Status);
        Assert.AreEqual(
            DnsFamilyMutationStatus.NoAction,
            restoredAgain.Interfaces[0].Ipv6.Status);
    }

    [TestMethod]
    public async Task RestorePreservesExternalDnsChangeAndReportsConflict()
    {
        var interfaceGuid = Guid.NewGuid();
        var platform = new FakeDnsSettingsPlatform(interfaceGuid);
        var sink = new RecordingCheckpointSink();
        var coordinator = new DnsSettingsTransactionCoordinator(platform, sink);
        var applied = await coordinator.ApplyLoopbackAsync([interfaceGuid]);
        platform.SetFamily(interfaceGuid, platform.Get(interfaceGuid).Ipv4 with
        {
            NameServer = "192.0.2.53",
            ProfileNameServer = "192.0.2.53",
        });

        var restored = await coordinator.RestoreAsync(applied);

        Assert.AreEqual(DnsTransactionPhase.Conflict, restored.Phase);
        Assert.AreEqual(
            DnsFamilyMutationStatus.Conflict,
            restored.Interfaces[0].Ipv4.Status);
        Assert.AreEqual("192.0.2.53", platform.Get(interfaceGuid).Ipv4.NameServer);
        Assert.IsTrue(DnsManagedFamilySettingsComparer.Instance.Equals(
            platform.Get(interfaceGuid).Ipv6,
            CreateFamily(DnsAddressFamily.Ipv6)));
    }

    [TestMethod]
    public async Task RestoreDoesNotOverwriteAnExternalSuffixOrRegistrationChange()
    {
        var interfaceGuid = Guid.NewGuid();
        var platform = new FakeDnsSettingsPlatform(interfaceGuid);
        var sink = new RecordingCheckpointSink();
        var coordinator = new DnsSettingsTransactionCoordinator(platform, sink);
        var applied = await coordinator.ApplyLoopbackAsync([interfaceGuid]);
        platform.SetFamily(interfaceGuid, platform.Get(interfaceGuid).Ipv4 with
        {
            Domain = "changed-after-apply.example",
            RegistrationEnabled = 0,
        });

        var restored = await coordinator.RestoreAsync(applied);

        Assert.AreEqual(DnsTransactionPhase.Restored, restored.Phase);
        Assert.AreEqual(
            "changed-after-apply.example",
            platform.Get(interfaceGuid).Ipv4.Domain);
        Assert.AreEqual(0U, platform.Get(interfaceGuid).Ipv4.RegistrationEnabled);
        Assert.IsTrue(platform.Get(interfaceGuid).Ipv4.UsesAutomaticNameServers);
    }

    [TestMethod]
    public async Task ApplyRechecksBaselineAndPreservesDriftBeforeFirstWrite()
    {
        var interfaceGuid = Guid.NewGuid();
        var platform = new FakeDnsSettingsPlatform(interfaceGuid);
        var sink = new RecordingCheckpointSink();
        var driftInjected = false;
        sink.AfterPersist = checkpoint =>
        {
            if (driftInjected || checkpoint.Phase != DnsTransactionPhase.Applying)
            {
                return;
            }

            driftInjected = true;
            platform.SetFamily(interfaceGuid, platform.Get(interfaceGuid).Ipv4 with
            {
                NameServer = "192.0.2.60",
                ProfileNameServer = "192.0.2.60",
            });
        };
        var coordinator = new DnsSettingsTransactionCoordinator(platform, sink);

        var exception = await Assert.ThrowsExactlyAsync<DnsTransactionException>(async () =>
        {
            await coordinator.ApplyLoopbackAsync([interfaceGuid]);
        });

        Assert.IsTrue(driftInjected);
        Assert.AreEqual("dns-apply-failed-recovery-conflict", exception.Code);
        Assert.AreEqual(DnsTransactionPhase.Conflict, exception.Checkpoint.Phase);
        Assert.AreEqual(0, platform.WriteCount);
        Assert.AreEqual("192.0.2.60", platform.Get(interfaceGuid).Ipv4.NameServer);
        Assert.AreEqual(
            DnsFamilyMutationStatus.Conflict,
            exception.Checkpoint.Interfaces[0].Ipv4.Status);
        Assert.AreEqual(
            "dns-external-drift-before-apply",
            exception.Checkpoint.Interfaces[0].Ipv4.OutcomeCode);
    }

    [TestMethod]
    public async Task RestoreRechecksAppliedStateAndPreservesDriftBeforeWrite()
    {
        var interfaceGuid = Guid.NewGuid();
        var platform = new FakeDnsSettingsPlatform(interfaceGuid);
        var sink = new RecordingCheckpointSink();
        var coordinator = new DnsSettingsTransactionCoordinator(platform, sink);
        var applied = await coordinator.ApplyLoopbackAsync([interfaceGuid]);
        var writesBeforeRestore = platform.WriteCount;
        var driftInjected = false;
        sink.AfterPersist = checkpoint =>
        {
            if (driftInjected || checkpoint.Phase != DnsTransactionPhase.Restoring)
            {
                return;
            }

            driftInjected = true;
            platform.SetFamily(interfaceGuid, platform.Get(interfaceGuid).Ipv4 with
            {
                NameServer = "192.0.2.61",
                ProfileNameServer = "192.0.2.61",
            });
        };

        var restored = await coordinator.RestoreAsync(applied);

        Assert.IsTrue(driftInjected);
        Assert.AreEqual(DnsTransactionPhase.Conflict, restored.Phase);
        Assert.AreEqual(writesBeforeRestore + 1, platform.WriteCount);
        Assert.AreEqual("192.0.2.61", platform.Get(interfaceGuid).Ipv4.NameServer);
        Assert.AreEqual(
            DnsFamilyMutationStatus.Conflict,
            restored.Interfaces[0].Ipv4.Status);
        Assert.AreEqual(
            "dns-external-drift-before-restore",
            restored.Interfaces[0].Ipv4.OutcomeCode);
        Assert.IsTrue(DnsManagedFamilySettingsComparer.Instance.Equals(
            platform.Get(interfaceGuid).Ipv6,
            CreateFamily(DnsAddressFamily.Ipv6)));
    }

    [TestMethod]
    public async Task CompensationRechecksAppliedStateAndPreservesDriftBeforeWrite()
    {
        var interfaceGuid = Guid.NewGuid();
        var platform = new FakeDnsSettingsPlatform(interfaceGuid)
        {
            FailAfterMutationOnWrite = 2,
        };
        var sink = new RecordingCheckpointSink();
        var driftInjected = false;
        sink.AfterPersist = checkpoint =>
        {
            if (driftInjected || checkpoint.Phase != DnsTransactionPhase.Compensating)
            {
                return;
            }

            driftInjected = true;
            platform.SetFamily(interfaceGuid, platform.Get(interfaceGuid).Ipv4 with
            {
                NameServer = "192.0.2.62",
                ProfileNameServer = "192.0.2.62",
            });
        };
        var coordinator = new DnsSettingsTransactionCoordinator(platform, sink);

        var exception = await Assert.ThrowsExactlyAsync<DnsTransactionException>(async () =>
        {
            await coordinator.ApplyLoopbackAsync([interfaceGuid]);
        });

        Assert.IsTrue(driftInjected);
        Assert.AreEqual("dns-apply-failed-recovery-conflict", exception.Code);
        Assert.AreEqual(DnsTransactionPhase.Conflict, exception.Checkpoint.Phase);
        Assert.AreEqual(3, platform.WriteCount);
        CollectionAssert.AreEqual(
            new[]
            {
                DnsAddressFamily.Ipv4,
                DnsAddressFamily.Ipv6,
                DnsAddressFamily.Ipv6,
            },
            platform.Writes.Select(static item => item.Family).ToArray());
        Assert.AreEqual("192.0.2.62", platform.Get(interfaceGuid).Ipv4.NameServer);
        Assert.AreEqual(
            "dns-external-drift-before-compensation",
            exception.Checkpoint.Interfaces[0].Ipv4.OutcomeCode);
        Assert.IsTrue(DnsManagedFamilySettingsComparer.Instance.Equals(
            platform.Get(interfaceGuid).Ipv6,
            CreateFamily(DnsAddressFamily.Ipv6)));
    }

    [TestMethod]
    public void PersistedSnapshotKeepsTemplateButDiagnosticTextRedactsIt()
    {
        const string template = "https://resolver.example/dns-query?token=secret";
        var family = CreateFamily(DnsAddressFamily.Ipv4) with
        {
            NameServer = "192.0.2.53",
            ServerProperties =
            [
                new DnsServerPropertySnapshot
                {
                    Version = 1,
                    ServerIndex = 0,
                    Kind = DnsServerPropertyKind.DnsOverHttps,
                    DnsOverHttps = new DnsOverHttpsSettingsSnapshot(template, 2),
                },
            ],
        };

        var json = JsonSerializer.Serialize(family);

        StringAssert.Contains(json, template);
        Assert.DoesNotContain(template, family.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(
            template,
            family.ServerProperties[0].ToString(),
            StringComparison.Ordinal);
    }

    private static DnsInterfaceFamilySettingsSnapshot CreateFamily(
        DnsAddressFamily family)
    {
        return new DnsInterfaceFamilySettingsSnapshot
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
    }

    private sealed class FakeDnsSettingsPlatform : IDnsSettingsPlatform
    {
        private readonly Dictionary<Guid, DnsInterfaceSettingsSnapshot> _snapshots;

        public FakeDnsSettingsPlatform(params Guid[] interfaceGuids)
        {
            _snapshots = interfaceGuids.ToDictionary(
                static item => item,
                static item => new DnsInterfaceSettingsSnapshot
                {
                    InterfaceGuid = item,
                    Ipv4 = CreateFamily(DnsAddressFamily.Ipv4),
                    Ipv6 = CreateFamily(DnsAddressFamily.Ipv6),
                    CapturedAt = DateTimeOffset.UtcNow,
                });
        }

        public int? FailAfterMutationOnWrite { get; init; }

        public Action<Guid, DnsAddressFamily>? BeforeWrite { get; set; }

        public int WriteCount { get; private set; }

        public List<(Guid InterfaceGuid, DnsAddressFamily Family)> Writes { get; } = [];

        public DnsInterfaceSettingsSnapshot Get(Guid interfaceGuid)
        {
            return _snapshots[interfaceGuid];
        }

        public void SetFamily(
            Guid interfaceGuid,
            DnsInterfaceFamilySettingsSnapshot family)
        {
            var current = _snapshots[interfaceGuid];
            _snapshots[interfaceGuid] = family.AddressFamily switch
            {
                DnsAddressFamily.Ipv4 => current with { Ipv4 = family },
                DnsAddressFamily.Ipv6 => current with { Ipv6 = family },
                _ => throw new ArgumentOutOfRangeException(nameof(family)),
            };
        }

        public ValueTask<DnsInterfaceSettingsSnapshot> CaptureAsync(
            Guid interfaceGuid,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(_snapshots[interfaceGuid] with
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
            BeforeWrite?.Invoke(interfaceGuid, settings.AddressFamily);
            WriteCount++;
            Writes.Add((interfaceGuid, settings.AddressFamily));
            var current = _snapshots[interfaceGuid].GetFamily(settings.AddressFamily);
            SetFamily(interfaceGuid, current with
            {
                NameServer = settings.NameServer,
                ProfileNameServer = settings.ProfileNameServer,
                ServerProperties = settings.ServerProperties,
                ProfileServerProperties = settings.ProfileServerProperties,
            });
            if (FailAfterMutationOnWrite == WriteCount)
            {
                throw new IOException("Injected DNS write failure.");
            }

            return ValueTask.CompletedTask;
        }
    }

    private sealed class RecordingCheckpointSink : IDnsTransactionCheckpointSink
    {
        public List<DnsTransactionCheckpoint> Checkpoints { get; } = [];

        public int? FailOnWrite { get; init; }

        public Action<DnsTransactionCheckpoint>? AfterPersist { get; set; }

        public ValueTask PersistAsync(
            DnsTransactionCheckpoint checkpoint,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (FailOnWrite == Checkpoints.Count + 1)
            {
                throw new IOException("Injected checkpoint failure.");
            }

            Checkpoints.Add(checkpoint);
            AfterPersist?.Invoke(checkpoint);
            return ValueTask.CompletedTask;
        }
    }
}
