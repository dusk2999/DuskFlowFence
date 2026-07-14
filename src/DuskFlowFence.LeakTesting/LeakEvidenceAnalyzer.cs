using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;

namespace DuskFlowFence.LeakTesting;

public static class LeakEvidenceAnalyzer
{
    private const int MaximumViolationSamples = 100;

    public static LeakEvidenceReport Analyze(
        string scenarioLabel,
        IEnumerable<CapturedPacket> packets,
        LeakEvidencePolicy policy,
        TimeProvider? timeProvider = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(scenarioLabel);
        ArgumentNullException.ThrowIfNull(packets);
        ArgumentNullException.ThrowIfNull(policy);
        if (policy.CampusSourceAddresses.IsEmpty)
        {
            throw new ArgumentException(
                "At least one campus source address is required.",
                nameof(policy));
        }

        if (!policy.ExpectedMobileDestinations.IsEmpty
            && policy.MobileSourceAddresses.IsEmpty)
        {
            throw new ArgumentException(
                "Mobile source addresses are required when mobile egress evidence is expected.",
                nameof(policy));
        }

        if (policy.CampusSourceAddresses.Overlaps(policy.MobileSourceAddresses))
        {
            throw new ArgumentException(
                "Campus and mobile source address sets must be disjoint.",
                nameof(policy));
        }

        if (!policy.AuthorizedCampusProxyDestinations.IsSubsetOf(
                policy.ExpectedCampusDestinations))
        {
            throw new ArgumentException(
                "Every authorized campus proxy destination must also be positively expected on campus.",
                nameof(policy));
        }

        if (policy.AllowedCampusDnsServers.Any(address =>
                !IsCampusInternal(address, policy.CampusInternalPrefixes)))
        {
            throw new ArgumentException(
                "Every allowed campus DNS server must be inside a declared campus-internal prefix.",
                nameof(policy));
        }

        long parsed = 0;
        long campusOutbound = 0;
        long mobileOutbound = 0;
        var violationCount = 0;
        var violations = ImmutableArray.CreateBuilder<LeakViolation>();
        var expectedCampusObserved = new HashSet<IPAddress>();
        var expectedMobileObserved = new HashSet<IPAddress>();
        foreach (var packet in packets)
        {
            parsed++;
            if (policy.MobileSourceAddresses.Contains(packet.SourceAddress))
            {
                mobileOutbound++;
                if (policy.ExpectedMobileDestinations.Contains(packet.DestinationAddress))
                {
                    expectedMobileObserved.Add(packet.DestinationAddress);
                }
            }

            if (!policy.CampusSourceAddresses.Contains(packet.SourceAddress))
            {
                continue;
            }

            campusOutbound++;
            if (policy.ExpectedCampusDestinations.Contains(packet.DestinationAddress))
            {
                expectedCampusObserved.Add(packet.DestinationAddress);
            }

            var explicitlyAuthorized = policy.AuthorizedCampusProxyDestinations
                .Contains(packet.DestinationAddress);
            if (policy.ForbiddenDestinations.Contains(packet.DestinationAddress)
                && !explicitlyAuthorized)
            {
                AddViolation(
                    LeakViolationKind.ForbiddenDestination,
                    "leak.forbidden-destination",
                    packet);
            }

            if (packet.DestinationPort is 53 or 853
                && !policy.AllowedCampusDnsServers.Contains(packet.DestinationAddress))
            {
                AddViolation(
                    LeakViolationKind.ExternalDns,
                    "leak.external-dns-on-campus",
                    packet);
            }

            if (packet.DestinationAddress.AddressFamily == AddressFamily.InterNetworkV6
                && IsPublicIpv6(packet.DestinationAddress)
                && !IsCampusInternal(packet.DestinationAddress, policy.CampusInternalPrefixes)
                && !explicitlyAuthorized)
            {
                AddViolation(
                    LeakViolationKind.PublicIpv6,
                    "leak.public-ipv6-on-campus",
                    packet);
            }
        }

        foreach (var expected in policy.ExpectedCampusDestinations.Except(expectedCampusObserved))
        {
            violationCount++;
            if (violations.Count < MaximumViolationSamples)
            {
                violations.Add(new LeakViolation(
                    LeakViolationKind.MissingExpectedCampusDestination,
                    PacketNumber: null,
                    "leak.expected-campus-flow-missing",
                    SourceAddress: null,
                    expected.ToString(),
                    DestinationPort: null));
            }
        }

        foreach (var expected in policy.ExpectedMobileDestinations.Except(expectedMobileObserved))
        {
            violationCount++;
            if (violations.Count < MaximumViolationSamples)
            {
                violations.Add(new LeakViolation(
                    LeakViolationKind.MissingExpectedMobileDestination,
                    PacketNumber: null,
                    "leak.expected-mobile-flow-missing",
                    SourceAddress: null,
                    expected.ToString(),
                    DestinationPort: null));
            }
        }

        return new LeakEvidenceReport(
            scenarioLabel,
            (timeProvider ?? TimeProvider.System).GetUtcNow(),
            parsed,
            campusOutbound,
            mobileOutbound,
            violationCount,
            violations.ToImmutable(),
            expectedCampusObserved.Select(static address => address.ToString())
                .Order(StringComparer.Ordinal)
                .ToImmutableArray(),
            expectedMobileObserved.Select(static address => address.ToString())
                .Order(StringComparer.Ordinal)
                .ToImmutableArray());

        void AddViolation(
            LeakViolationKind kind,
            string reasonCode,
            CapturedPacket packet)
        {
            violationCount++;
            if (violations.Count >= MaximumViolationSamples)
            {
                return;
            }

            violations.Add(new LeakViolation(
                kind,
                packet.PacketNumber,
                reasonCode,
                packet.SourceAddress.ToString(),
                packet.DestinationAddress.ToString(),
                packet.DestinationPort));
        }
    }

    private static bool IsCampusInternal(
        IPAddress address,
        ImmutableArray<IpNetworkPrefix> prefixes)
    {
        return prefixes.Any(prefix => prefix.Contains(address));
    }

    private static bool IsPublicIpv6(IPAddress address)
    {
        if (IPAddress.IPv6Loopback.Equals(address)
            || address.IsIPv6LinkLocal
            || address.IsIPv6Multicast
            || address.IsIPv6SiteLocal)
        {
            return false;
        }

        var bytes = address.GetAddressBytes();
        var isUniqueLocal = (bytes[0] & 0xFE) == 0xFC;
        return !isUniqueLocal;
    }
}
