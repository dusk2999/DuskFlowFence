using System.Collections.Immutable;
using DuskFlowFence.Domain;

namespace DuskFlowFence.Tests.Unit.Domain;

internal static class PolicyTestData
{
    internal static readonly DateTimeOffset StartTime = new(
        2026,
        7,
        13,
        8,
        0,
        0,
        TimeSpan.Zero);

    internal static InterfaceFacts Campus(
        int id = 1,
        HealthStatus publicHealth = HealthStatus.Healthy,
        NetworkMediaType mediaType = NetworkMediaType.Ethernet,
        string? ssid = null,
        RememberedInterfaceRole rememberedRole = RememberedInterfaceRole.None,
        HealthStatus campusProbeHealth = HealthStatus.Healthy,
        uint metric = 10,
        bool campusFingerprint = false) =>
        Interface(
            id,
            mediaType,
            ssid,
            rememberedRole,
            campusProbeHealth,
            publicHealth,
            metric,
            hasDefaultRoute: true,
            matchesCampusFingerprint: campusFingerprint);

    internal static InterfaceFacts Mobile(
        int id = 2,
        HealthStatus publicHealth = HealthStatus.Healthy,
        NetworkMediaType mediaType = NetworkMediaType.WiFi,
        string? ssid = "phone-hotspot",
        RememberedInterfaceRole rememberedRole = RememberedInterfaceRole.None,
        HealthStatus campusProbeHealth = HealthStatus.Unhealthy,
        uint metric = 20,
        bool hasDefaultRoute = true,
        bool mobileFingerprint = false) =>
        Interface(
            id,
            mediaType,
            ssid,
            rememberedRole,
            campusProbeHealth,
            publicHealth,
            metric,
            hasDefaultRoute,
            matchesMobileFingerprint: mobileFingerprint);

    internal static InterfaceFacts Unknown(
        int id = 3,
        bool linkActive = true,
        bool hasDefaultRoute = true) =>
        Interface(
            id,
            NetworkMediaType.Ethernet,
            ssid: null,
            RememberedInterfaceRole.None,
            HealthStatus.Unhealthy,
            HealthStatus.Healthy,
            metric: 50,
            hasDefaultRoute,
            operationalStatus: linkActive
                ? InterfaceOperationalStatus.Up
                : InterfaceOperationalStatus.Down,
            linkHealth: linkActive ? HealthStatus.Healthy : HealthStatus.Unhealthy);

    internal static InterfaceFacts Tun(
        int id,
        bool expected) =>
        Interface(
            id,
            NetworkMediaType.Tun,
            ssid: null,
            RememberedInterfaceRole.None,
            HealthStatus.Unhealthy,
            HealthStatus.Healthy,
            metric: 1,
            hasDefaultRoute: true,
            isTun: true,
            isExpectedTun: expected);

    internal static InterfaceFacts Interface(
        int id,
        NetworkMediaType mediaType,
        string? ssid,
        RememberedInterfaceRole rememberedRole,
        HealthStatus campusProbeHealth,
        HealthStatus publicHealth,
        uint metric,
        bool hasDefaultRoute,
        InterfaceOperationalStatus operationalStatus = InterfaceOperationalStatus.Up,
        HealthStatus linkHealth = HealthStatus.Healthy,
        bool matchesCampusFingerprint = false,
        bool matchesMobileFingerprint = false,
        bool isTun = false,
        bool isExpectedTun = false,
        bool isVpn = false) =>
        new(
            new InterfaceSnapshot(
                new NetworkInterfaceId(GuidFrom(id), (ulong)id, (uint)id, (uint)(id + 1000)),
                $"interface-{id}",
                $"adapter-{id}",
                mediaType,
                operationalStatus,
                ssid,
                ImmutableArray<string>.Empty,
                ImmutableArray<string>.Empty,
                ImmutableArray<string>.Empty,
                ImmutableArray<RouteFact>.Empty,
                ImmutableArray<string>.Empty,
                ImmutableArray<string>.Empty,
                hasDefaultRoute,
                metric,
                NetworkProfileKind.Public,
                isTun,
                isExpectedTun,
                isVpn,
                rememberedRole,
                matchesCampusFingerprint,
                matchesMobileFingerprint,
                Fingerprint: null,
                StartTime),
            new InterfaceHealthFacts(
                linkHealth,
                campusProbeHealth,
                publicHealth,
                StartTime));

    internal static ProtectionFacts Facts(
        long generation,
        DateTimeOffset observedAt,
        IEnumerable<InterfaceFacts> interfaces,
        V2rayNRuntimeStatus v2rayNStatus = V2rayNRuntimeStatus.Ready,
        ProxyNodeHealth nodeHealth = ProxyNodeHealth.Healthy,
        bool sessionRequested = true,
        RecoveryStatus recoveryStatus = RecoveryStatus.NotRequired,
        bool componentsVerified = true,
        bool requiresArming = false,
        IEnumerable<PolicyConflict>? conflicts = null,
        string runtimeFingerprint = "runtime-default",
        long runtimeReconfigurationEpoch = 0) =>
        new(
            generation,
            observedAt,
            sessionRequested,
            recoveryStatus,
            componentsVerified,
            requiresArming,
            v2rayNStatus,
            nodeHealth,
            new NetworkFactsSnapshot(interfaces.ToImmutableArray()),
            conflicts?.ToImmutableArray() ?? ImmutableArray<PolicyConflict>.Empty,
            runtimeFingerprint,
            runtimeReconfigurationEpoch);

    internal static PolicyEvaluationResult Evaluate(
        ProtectionFacts facts,
        PolicyContext? context = null,
        PolicyCommand? command = null,
        PolicySettings? settings = null) =>
        PolicyEngine.Evaluate(
            new PolicyEvaluationRequest(
                facts,
                context ?? PolicyContext.Initial,
                settings ?? PolicySettings.Default,
                command ?? PolicyCommand.None));

    internal static PolicyEvaluationResult ReachStable(
        IEnumerable<InterfaceFacts> interfaces,
        ProxyNodeHealth nodeHealth = ProxyNodeHealth.Healthy,
        V2rayNRuntimeStatus v2rayNStatus = V2rayNRuntimeStatus.Ready)
    {
        var materialized = interfaces.ToArray();
        var arming = Evaluate(Facts(
            1,
            StartTime,
            materialized,
            v2rayNStatus,
            nodeHealth));

        return Evaluate(
            Facts(
                2,
                StartTime.AddSeconds(1),
                materialized,
                v2rayNStatus,
                nodeHealth),
            arming.NextContext);
    }

    private static Guid GuidFrom(int value)
    {
        var bytes = new byte[16];
        BitConverter.GetBytes(value).CopyTo(bytes, 0);
        return new Guid(bytes);
    }
}
