using System.Collections.Immutable;
using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;
using DuskFlowFence.Network.Abstractions;
using DuskFlowFence.Network.Abstractions.Wfp;
using DuskFlowFence.Recovery;
using DuskFlowFence.Service.Coordination;
using DuskFlowFence.Service.Runtime;

namespace DuskFlowFence.Tests.Integration.Wfp;

[TestClass]
public sealed class WfpPolicyPlanFactoryTests
{
    private const string CorePath = @"C:\DuskFlowFenceTest\xray.exe";
    private const string ServicePath = @"C:\DuskFlowFenceTest\DuskFlowFence.Service.exe";
    private const string BrokerPath = @"C:\DuskFlowFenceTest\DuskFlowFence.DnsBroker.exe";
    private const string RelayPath = @"C:\DuskFlowFenceTest\DuskFlowFence.DirectRelay.exe";
    private const string ShimPath = @"C:\DuskFlowFenceTest\DuskFlowFence.CoreShim.exe";
    private const string JournalCorePath = @"C:\DuskFlowFenceTest\v2rayN\bin\xray.exe";
    private const string JournalBackupPath =
        @"C:\DuskFlowFenceTest\v2rayN\bin\xray.duskflowfence-real.exe";
    private const string ConfiguredDohAddress = "198.51.100.53";

    [TestMethod]
    public void ConflictBlockedGuardsUnknownPhysicalInterfaceAndServiceHasNoPermits()
    {
        var now = DateTimeOffset.UtcNow;
        var networkFacts = new NetworkFactsSnapshot(
            [
                CreateInterface(
                    id: 1,
                    campusProbe: HealthStatus.Healthy,
                    dhcpDnsServers: ["172.16.206.53"],
                    now),
                CreateInterface(
                    id: 2,
                    campusProbe: HealthStatus.Unknown,
                    dhcpDnsServers: [],
                    now),
                CreateInterface(
                    id: 3,
                    campusProbe: HealthStatus.Unknown,
                    dhcpDnsServers: [],
                    now,
                    mediaType: NetworkMediaType.Loopback),
                CreateInterface(
                    id: 4,
                    campusProbe: HealthStatus.Unknown,
                    dhcpDnsServers: [],
                    now,
                    mediaType: NetworkMediaType.Tun,
                    isTunInterface: true),
            ]);
        var evaluation = PolicyEngine.Evaluate(new PolicyEvaluationRequest(
            new ProtectionFacts(
                Generation: 1,
                now,
                ProtectionSessionRequested: true,
                RecoveryStatus.NotRequired,
                SafetyComponentsVerified: true,
                RequiresArming: false,
                V2rayNRuntimeStatus.Ready,
                ProxyNodeHealth.Healthy,
                networkFacts,
                ImmutableArray<PolicyConflict>.Empty),
            PolicyContext.Initial,
            PolicySettings.Default,
            PolicyCommand.None));
        Assert.AreEqual(ProtectionState.ConflictBlocked, evaluation.Snapshot.State);

        var ruleSet = CreateFactory().CompileTarget(
            evaluation.Snapshot,
            CreateSettings(),
            CreateObservation(networkFacts, evaluation.Snapshot.Network.RoleSignature, now));
        var unknown = new WfpInterfaceLuid(2);

        CollectionAssert.AreEquivalent(
            Enum.GetValues<WfpAddressFamily>(),
            ruleSet.Rules
                .Where(rule =>
                    rule.Group == WfpGuardGroup.CoreCampusGuard &&
                    rule.Action == WfpFilterAction.Block &&
                    !rule.Conditions.OfType<WfpInterfaceCondition>().Any() &&
                    !rule.Conditions.OfType<WfpNextHopInterfaceCondition>().Any() &&
                    rule.Conditions.Contains(
                        new WfpApplicationCondition(new WfpApplicationPath(CorePath))))
                .Select(static rule => rule.AddressFamily)
                .ToArray());
        Assert.HasCount(
            1,
            ruleSet.Rules.Where(rule =>
                rule.Group == WfpGuardGroup.GlobalCampusIpv6Guard &&
                rule.Action == WfpFilterAction.Block &&
                rule.Conditions.Contains(new WfpNextHopInterfaceCondition(unknown))));
        Assert.HasCount(
            6,
            ruleSet.Rules.Where(rule =>
                rule.Group == WfpGuardGroup.GlobalCampusDnsGuard &&
                rule.Action == WfpFilterAction.Block &&
                rule.Conditions.Contains(new WfpNextHopInterfaceCondition(unknown)) &&
                !rule.Conditions.OfType<WfpRemoteAddressCondition>().Any()));

        var configuredDohPrefix = WfpIpPrefix.Parse($"{ConfiguredDohAddress}/32");
        Assert.IsTrue(ruleSet.Rules.Any(rule =>
            rule.Group == WfpGuardGroup.GlobalCampusDnsGuard &&
            rule.Action == WfpFilterAction.Block &&
            rule.Conditions.Contains(new WfpNextHopInterfaceCondition(unknown)) &&
            rule.Conditions.Contains(new WfpRemoteAddressCondition(configuredDohPrefix))));

        var serviceRules = ruleSet.Rules
            .Where(static rule => rule.Group == WfpGuardGroup.ServiceProbeGuard)
            .ToArray();
        Assert.IsNotEmpty(serviceRules);
        Assert.IsTrue(serviceRules.All(static rule =>
            rule.Action == WfpFilterAction.Block &&
            rule.Conditions.OfType<WfpProtocolCondition>().Single().Protocol is
                WfpIpProtocol.Tcp or WfpIpProtocol.Udp));
        Assert.IsFalse(serviceRules.Any(rule =>
            rule.Conditions.Contains(new WfpNextHopInterfaceCondition(new WfpInterfaceLuid(3))) ||
            rule.Conditions.Contains(new WfpNextHopInterfaceCondition(new WfpInterfaceLuid(4)))));
        Assert.IsFalse(serviceRules.Any(rule =>
            rule.Conditions.Any(condition =>
                condition is WfpRemoteAddressCondition address &&
                address.Prefix.Equals(configuredDohPrefix))));
    }

    [TestMethod]
    public void ProtectedCoreIsGloballyBlockedAndPermittedOnlyByMobileLuidAndSource()
    {
        var now = DateTimeOffset.UtcNow;
        var networkFacts = new NetworkFactsSnapshot(
            [
                CreateInterface(
                    id: 1,
                    campusProbe: HealthStatus.Healthy,
                    dhcpDnsServers: ["172.16.206.53"],
                    now,
                    ipv4Addresses: ["172.16.206.20"]),
                CreateInterface(
                    id: 2,
                    campusProbe: HealthStatus.Unknown,
                    dhcpDnsServers: [],
                    now,
                    mediaType: NetworkMediaType.WiFi,
                    ssid: "phone-hotspot",
                    ipv4Addresses: ["192.168.43.20"],
                    ipv6Addresses: ["2001:db8:43::20"]),
            ]);
        var first = PolicyEngine.Evaluate(new PolicyEvaluationRequest(
            new ProtectionFacts(
                Generation: 1,
                now,
                ProtectionSessionRequested: true,
                RecoveryStatus.NotRequired,
                SafetyComponentsVerified: true,
                RequiresArming: false,
                V2rayNRuntimeStatus.Ready,
                ProxyNodeHealth.Healthy,
                networkFacts,
                ImmutableArray<PolicyConflict>.Empty),
            PolicyContext.Initial,
            PolicySettings.Default,
            PolicyCommand.None));
        var evaluation = PolicyEngine.Evaluate(new PolicyEvaluationRequest(
            new ProtectionFacts(
                Generation: 2,
                now.AddSeconds(1),
                ProtectionSessionRequested: true,
                RecoveryStatus.NotRequired,
                SafetyComponentsVerified: true,
                RequiresArming: false,
                V2rayNRuntimeStatus.Ready,
                ProxyNodeHealth.Healthy,
                networkFacts,
                ImmutableArray<PolicyConflict>.Empty),
            first.NextContext,
            PolicySettings.Default,
            PolicyCommand.None));
        Assert.AreEqual(ProtectionState.Protected, evaluation.Snapshot.State);

        var rules = CreateFactory().CompileTarget(
            evaluation.Snapshot,
            CreateSettings(),
            CreateObservation(networkFacts, evaluation.Snapshot.Network.RoleSignature, now))
            .Rules
            .Where(static rule => rule.Group == WfpGuardGroup.CoreCampusGuard)
            .ToArray();

        Assert.HasCount(
            2,
            rules.Where(static rule =>
                rule.Action == WfpFilterAction.Block &&
                !rule.Conditions.OfType<WfpInterfaceCondition>().Any() &&
                !rule.Conditions.OfType<WfpNextHopInterfaceCondition>().Any() &&
                !rule.Conditions.OfType<WfpLocalAddressCondition>().Any()));
        Assert.HasCount(
            2,
            rules.Where(static rule =>
                rule.Action == WfpFilterAction.Permit &&
                rule.Weight == WfpRuleWeights.VerifiedCoreEgressPermit &&
                rule.Conditions.Contains(new WfpInterfaceCondition(new WfpInterfaceLuid(2))) &&
                rule.Conditions.Contains(
                    new WfpNextHopInterfaceCondition(new WfpInterfaceLuid(2)))));
        Assert.IsTrue(rules.Any(static rule =>
            rule.Conditions.Contains(new WfpLocalAddressCondition(
                WfpIpPrefix.Parse("192.168.43.20/32")))));
        Assert.IsTrue(rules.Any(static rule =>
            rule.Conditions.Contains(new WfpLocalAddressCondition(
                WfpIpPrefix.Parse("2001:db8:43::20/128")))));
        Assert.IsFalse(rules.Any(static rule =>
            rule.Action == WfpFilterAction.Permit &&
            (rule.Conditions.Contains(new WfpInterfaceCondition(new WfpInterfaceLuid(1))) ||
             rule.Conditions.Contains(
                 new WfpNextHopInterfaceCondition(new WfpInterfaceLuid(1))))));
    }

    [TestMethod]
    public void RecoveryGuardCompilesAndInstallsFromJournalPathsWithoutObservation()
    {
        var now = DateTimeOffset.UtcNow;
        var swap = CreateCoreSwap(JournalCorePath, JournalBackupPath, now);

        var ruleSet = DurableRecoveryGuard.Compile(
            CreateFactory(),
            generation: 17,
            CreateSettings(),
            swap,
            ShimPath);
        using var session = new RecordingWfpSession();
        session.ReplaceRuleSet(ruleSet);

        Assert.IsNotEmpty(ruleSet.Rules);
        Assert.AreEqual(17, session.ActiveGeneration);
        Assert.AreSame(ruleSet, session.Installed);
        Assert.IsFalse(ruleSet.Rules.Any(static rule =>
            rule.Conditions.Any(static condition => condition is
                WfpInterfaceCondition or WfpNextHopInterfaceCondition)));
        Assert.IsTrue(ruleSet.Rules.Any(static rule =>
            rule.Group == WfpGuardGroup.GlobalCampusIpv6Guard &&
            rule.Action == WfpFilterAction.Block &&
            rule.Conditions.Count == 0));
        Assert.IsTrue(ruleSet.Rules.Any(static rule =>
            rule.Group == WfpGuardGroup.ServiceProbeGuard &&
            rule.Action == WfpFilterAction.Block));
        foreach (var path in new[] { JournalCorePath, JournalBackupPath, ShimPath })
        {
            CollectionAssert.AreEquivalent(
                Enum.GetValues<WfpAddressFamily>(),
                ruleSet.Rules
                    .Where(rule =>
                        rule.Group == WfpGuardGroup.CoreCampusGuard &&
                        rule.Action == WfpFilterAction.Block &&
                        rule.Conditions.Contains(new WfpApplicationCondition(
                            new WfpApplicationPath(path))))
                    .Select(static rule => rule.AddressFamily)
                    .ToArray());
        }
    }

    [TestMethod]
    public void RecoveryGuardRejectsMissingProtectedCoreIdentity()
    {
        Assert.ThrowsExactly<ArgumentException>(() =>
            CreateFactory().CompileRecoveryGuard(
                generation: 18,
                CreateSettings(),
                []));
        var exception = Assert.ThrowsExactly<ProtectionCoordinatorException>(() =>
            DurableRecoveryGuard.Compile(
                CreateFactory(),
                generation: 18,
                CreateSettings(),
                coreSwap: null));
        Assert.AreEqual("runtime.protected-core-unidentified", exception.ReasonCode);
    }

    [TestMethod]
    public void RecoveryGuardUsesKnownCoreShimIdentityForDnsOnlyRecovery()
    {
        var ruleSet = DurableRecoveryGuard.Compile(
            CreateFactory(),
            generation: 19,
            CreateSettings(),
            coreSwap: null,
            ShimPath);

        CollectionAssert.AreEquivalent(
            Enum.GetValues<WfpAddressFamily>(),
            ruleSet.Rules
                .Where(rule =>
                    rule.Group == WfpGuardGroup.CoreCampusGuard
                    && rule.Action == WfpFilterAction.Block
                    && rule.Conditions.Contains(new WfpApplicationCondition(
                        new WfpApplicationPath(ShimPath))))
                .Select(static rule => rule.AddressFamily)
                .ToArray());
    }

    [TestMethod]
    public void EmergencyCoreIdentitySetIncludesEveryRuntimeAndJournalPath()
    {
        var now = DateTimeOffset.UtcNow;
        var observation = CreateObservation(
            NetworkFactsSnapshot.Empty,
            roleSignature: "core-identities",
            now);
        var swap = CreateCoreSwap(JournalCorePath, JournalBackupPath, now);

        var paths = EmergencyProtectedCorePathSet.Create(observation, swap);

        CollectionAssert.AreEquivalent(
            new[] { CorePath, JournalCorePath, JournalBackupPath },
            paths);
        CollectionAssert.AreEquivalent(
            new[] { JournalCorePath, JournalBackupPath, ShimPath },
            EmergencyProtectedCorePathSet.CreateFromJournal(swap, ShimPath));
        Assert.ThrowsExactly<ProtectionCoordinatorException>(() =>
            EmergencyProtectedCorePathSet.Create(
                observation,
                swap with { BackupPath = string.Empty }));
    }

    [TestMethod]
    public void ExistingStandardSiblingCoreIsPreguardedBeforeCoreTypeSwitch()
    {
        var root = Path.Combine(
            Path.GetTempPath(),
            "DuskFlowFence-core-set-" + Guid.NewGuid().ToString("N"));
        try
        {
            var xray = Path.Combine(root, "bin", "xray", "xray.exe");
            var singBox = Path.Combine(root, "bin", "sing_box", "sing-box.exe");
            var unrelated = Path.Combine(root, "bin", "sing_box", "helper.exe");
            Directory.CreateDirectory(Path.GetDirectoryName(xray)!);
            Directory.CreateDirectory(Path.GetDirectoryName(singBox)!);
            File.WriteAllBytes(Path.Combine(root, "v2rayN.exe"), [1]);
            File.WriteAllBytes(xray, [2]);
            File.WriteAllBytes(singBox, [3]);
            File.WriteAllBytes(unrelated, [4]);
            var now = DateTimeOffset.UtcNow;
            var observation = new RuntimeObservation(
                new NetworkInventorySnapshot(
                    now,
                    ImmutableArray<NetworkInterfaceSnapshot>.Empty),
                NetworkFactsSnapshot.Empty,
                new V2rayNRuntimeObservation
                {
                    Status = V2rayNRuntimeStatus.Ready,
                    ExecutablePath = Path.Combine(root, "v2rayN.exe"),
                    CoreExecutablePath = xray,
                    CoreKind = "xray",
                    TunEnabled = true,
                    NodeHealth = ProxyNodeHealth.Healthy,
                },
                "core-switch",
                now);

            var paths = V2rayNProtectedCorePathSet.Create(observation);

            CollectionAssert.AreEquivalent(
                new[] { Path.GetFullPath(xray), Path.GetFullPath(singBox) },
                paths);
            CollectionAssert.DoesNotContain(paths, Path.GetFullPath(unrelated));
        }
        finally
        {
            if (Directory.Exists(root))
            {
                Directory.Delete(root, recursive: true);
            }
        }
    }

    private static WfpPolicyPlanFactory CreateFactory() => new(
        new ProtectionExecutablePaths(
            ServicePath,
            BrokerPath,
            RelayPath,
            ShimPath));

    private static DuskFlowFenceSettings CreateSettings() => new()
    {
        CampusProbeUri = DuskFlowFenceSettings.DefaultCampusProbe,
        ExternalDoh = new DohProfile
        {
            DisplayName = "test-doh",
            Endpoint = "https://dns.example/dns-query",
            TlsHostName = "dns.example",
            BootstrapAddresses = [ConfiguredDohAddress],
        },
    };

    private static RuntimeObservation CreateObservation(
        NetworkFactsSnapshot networkFacts,
        string roleSignature,
        DateTimeOffset now) => new(
        new NetworkInventorySnapshot(now, ImmutableArray<NetworkInterfaceSnapshot>.Empty),
        networkFacts,
        new V2rayNRuntimeObservation
        {
            Status = V2rayNRuntimeStatus.Ready,
            CoreExecutablePath = CorePath,
            CoreKind = "xray",
            TunEnabled = true,
            NodeHealth = ProxyNodeHealth.Healthy,
        },
        roleSignature,
        now);

    private static CoreBinarySwapRecoveryState CreateCoreSwap(
        string corePath,
        string backupPath,
        DateTimeOffset now) => new(
        Guid.NewGuid(),
        "xray",
        "7.0.0",
        corePath,
        backupPath,
        new string('a', 64),
        new string('b', 64),
        "Installed",
        now,
        new string('c', 64));

    private static InterfaceFacts CreateInterface(
        int id,
        HealthStatus campusProbe,
        ImmutableArray<string> dhcpDnsServers,
        DateTimeOffset now,
        NetworkMediaType mediaType = NetworkMediaType.Ethernet,
        bool isTunInterface = false,
        string? ssid = null,
        ImmutableArray<string> ipv4Addresses = default,
        ImmutableArray<string> ipv6Addresses = default)
    {
        var guidBytes = new byte[16];
        BitConverter.GetBytes(id).CopyTo(guidBytes, 0);
        return new InterfaceFacts(
            new InterfaceSnapshot(
                new NetworkInterfaceId(
                    new Guid(guidBytes),
                    (ulong)id,
                    (uint)id,
                    (uint)(id + 100)),
                $"interface-{id}",
                $"adapter-{id}",
                mediaType,
                InterfaceOperationalStatus.Up,
                Ssid: ssid,
                Ipv4Addresses: ipv4Addresses.IsDefault ? [] : ipv4Addresses,
                Ipv6Addresses: ipv6Addresses.IsDefault ? [] : ipv6Addresses,
                Gateways: [],
                Routes: [new RouteFact("0.0.0.0/0", 10, IsDefaultRoute: true)],
                DhcpDnsServers: dhcpDnsServers,
                DnsSuffixes: [],
                HasDefaultRoute: true,
                RouteMetric: (uint)(10 + id),
                NetworkProfileKind.Public,
                IsTunInterface: isTunInterface,
                IsExpectedV2rayNTun: false,
                IsVpnInterface: false,
                RememberedInterfaceRole.None,
                MatchesRememberedCampusFingerprint: false,
                MatchesRememberedMobileFingerprint: false,
                Fingerprint: null,
                now),
            new InterfaceHealthFacts(
                HealthStatus.Healthy,
                campusProbe,
                HealthStatus.Healthy,
                now));
    }

    private sealed class RecordingWfpSession : IWfpPolicySession
    {
        internal WfpCompiledRuleSet? Installed { get; private set; }

        public long? ActiveGeneration => Installed?.Generation;

        public IReadOnlyList<ulong> ActiveFilterIds => [];

        public void ReplaceRuleSet(
            WfpCompiledRuleSet ruleSet,
            WfpTransactionCommitGuard? commitGuard = null)
        {
            commitGuard?.ThrowIfCommitRejected();
            Installed = ruleSet;
        }

        public void Dispose()
        {
        }
    }
}
