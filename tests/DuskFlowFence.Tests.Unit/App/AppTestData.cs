using System.Collections.Immutable;
using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;

namespace DuskFlowFence.Tests.Unit.App;

internal static class AppTestData
{
    public static DuskFlowFenceSettings ReadySettings(bool firstRunCompleted = false) => new()
    {
        ExternalDoh = new DohProfile
        {
            DisplayName = "Test DoH",
            Endpoint = "https://dns.example.test/dns-query",
            TlsHostName = "dns.example.test",
            BootstrapAddresses = ["203.0.113.53"],
        },
        V2rayNPath = Path.GetFullPath("v2rayN.exe"),
        FirstRunCompleted = firstRunCompleted,
    };

    public static StatusSnapshot ReadyStatus(
        Guid? leaseId = null,
        long sequence = 1,
        ProtectionState state = ProtectionState.Protected,
        OutageId? outageId = null,
        bool promptRequired = false) => new()
        {
            ServiceInstanceId = Guid.Parse("8959093d-aa98-4501-baa8-e9cc1660ac2d"),
            LeaseId = leaseId ?? Guid.NewGuid(),
            Sequence = sequence,
            Generation = sequence,
            CreatedAt = DateTimeOffset.UtcNow,
            State = state,
            PrimaryReason = state switch
            {
                ProtectionState.MobileLostBlocked => PolicyReasonCode.MobileUnavailable,
                ProtectionState.CampusOverride => PolicyReasonCode.CampusOverrideActive,
                ProtectionState.Idle => PolicyReasonCode.NoActiveProtectionSession,
                _ => PolicyReasonCode.ProtectedWithDualEgress,
            },
            Reasons = [PolicyReasonCode.ProtectedWithDualEgress],
            Interfaces =
        [
            new InterfaceStatus(
                new NetworkInterfaceId(Guid.NewGuid(), 11, 11, 11),
                "校园有线",
                InterfaceRole.Campus,
                HealthStatus.Healthy,
                HealthStatus.Healthy,
                HealthStatus.Healthy,
                IsSelected: true,
                IsRemembered: true),
            new InterfaceStatus(
                new NetworkInterfaceId(Guid.NewGuid(), 22, 22, 22),
                "手机热点",
                InterfaceRole.MobileCandidate,
                HealthStatus.Healthy,
                HealthStatus.Unhealthy,
                HealthStatus.Healthy,
                IsSelected: true,
                IsRemembered: true),
        ],
            V2rayNStatus = V2rayNRuntimeStatus.Ready,
            V2rayNPath = Path.GetFullPath("v2rayN.exe"),
            V2rayNVersion = "7.23.4",
            V2rayNCoreKind = "sing-box",
            TunEnabled = true,
            ActiveNodeDisplayId = "node-7B2F",
            CampusInternalHealth = HealthStatus.Healthy,
            CampusPublicHealth = HealthStatus.Healthy,
            MobilePublicHealth = HealthStatus.Healthy,
            NodeHealth = ProxyNodeHealth.Healthy,
            DnsMode = "DoH · 手机出口",
            Ipv6Egress = "手机出口",
            ActiveOutageId = outageId,
            PromptRequired = promptRequired,
            CanOfferCampusOverride = state == ProtectionState.MobileLostBlocked,
            IsHighRisk = state == ProtectionState.CampusOverride,
            RecoveryRequired = false,
            SettingsRevision = 4,
            FirstRunCompleted = false,
            SettingsValidationCodes = [],
            LeakSelfTest = PassedLeakSelfTest(),
        };

    public static LeakSelfTestStatus PassedLeakSelfTest()
    {
        var now = DateTimeOffset.UtcNow;
        return new LeakSelfTestStatus(
            Guid.NewGuid(),
            LeakSelfTestState.Passed,
            now.AddSeconds(-2),
            now,
            Enum.GetValues<LeakSelfTestCheckKind>()
                .Select(kind => new LeakSelfTestCheck(
                    kind,
                    LeakSelfTestState.Passed,
                    "test.passed"))
                .ToImmutableArray());
    }
}
