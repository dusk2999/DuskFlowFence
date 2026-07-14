using System.Collections.Immutable;

namespace DuskFlowFence.Domain;

[Flags]
public enum CampusEvidence
{
    None = 0,
    RememberedCampus = 1 << 0,
    DirectedCampusProbe = 1 << 1,
    CampusSsid = 1 << 2,
    RememberedCampusFingerprint = 1 << 3,
}

[Flags]
public enum MobileEvidence
{
    None = 0,
    RememberedMobile = 1 << 0,
    NonCampusWiFi = 1 << 1,
    UsbTethering = 1 << 2,
    RememberedMobileFingerprint = 1 << 3,
}

public enum InterfaceRole
{
    Campus,
    MobileCandidate,
    Unknown,
    Ignored,
    Ineligible,
}

public enum InterfaceClassificationReason
{
    RememberedCampus,
    DirectedCampusProbeSucceeded,
    CampusSsidMatched,
    CampusFingerprintMatched,
    RememberedMobile,
    MobileFingerprintMatched,
    NonCampusWiFiCandidate,
    UsbTetheringCandidate,
    UserIgnored,
    ExpectedV2rayNTun,
    OtherTunOrVpn,
    NonEgressVirtualInterface,
    NoReliableEvidence,
}

public sealed record InterfaceClassification(
    InterfaceFacts Facts,
    InterfaceRole Role,
    InterfaceClassificationReason Reason,
    CampusEvidence CampusEvidence,
    MobileEvidence MobileEvidence,
    bool IsLinkActive,
    bool IsSafeMobile)
{
    public NetworkInterfaceId Id => Facts.Snapshot.Id;
}

public sealed record NetworkClassification(
    ImmutableArray<InterfaceClassification> Interfaces,
    ImmutableArray<InterfaceClassification> CampusInterfaces,
    ImmutableArray<InterfaceClassification> SafeMobileInterfaces,
    ImmutableArray<InterfaceClassification> UnknownActiveInterfaces,
    ImmutableArray<InterfaceClassification> ConflictingTunOrVpnInterfaces,
    InterfaceClassification? SelectedCampusInterface,
    InterfaceClassification? SelectedMobileInterface,
    string RoleSignature)
{
    public bool HasCampus => !CampusInterfaces.IsDefaultOrEmpty;

    public bool HasSafeMobile => SelectedMobileInterface is not null;

    public bool HasUnknownEgress => !UnknownActiveInterfaces.IsDefaultOrEmpty;

    public bool HasConflictingTunOrVpn => !ConflictingTunOrVpnInterfaces.IsDefaultOrEmpty;
}

public sealed class InterfaceClassifierOptions
{
    private static readonly StringComparer SsidComparer = StringComparer.OrdinalIgnoreCase;

    public InterfaceClassifierOptions(IEnumerable<string> campusSsids)
    {
        ArgumentNullException.ThrowIfNull(campusSsids);

        CampusSsids = campusSsids
            .Where(static value => !string.IsNullOrWhiteSpace(value))
            .Select(static value => value.Trim())
            .ToImmutableHashSet(SsidComparer);
    }

    public static InterfaceClassifierOptions Default { get; } = new(["aygxy"]);

    public ImmutableHashSet<string> CampusSsids { get; }

    public bool IsCampusSsid(string? ssid) =>
        !string.IsNullOrWhiteSpace(ssid) && CampusSsids.Contains(ssid);
}

public static class InterfaceClassifier
{
    public static NetworkClassification Classify(
        NetworkFactsSnapshot networkFacts,
        InterfaceClassifierOptions options)
    {
        ArgumentNullException.ThrowIfNull(networkFacts);
        ArgumentNullException.ThrowIfNull(options);

        var facts = networkFacts.Interfaces.IsDefault
            ? ImmutableArray<InterfaceFacts>.Empty
            : networkFacts.Interfaces;

        var classifications = facts
            .Select(item => Classify(item, options))
            .ToImmutableArray();

        var campus = classifications
            .Where(static item => item.Role == InterfaceRole.Campus && item.IsLinkActive)
            .OrderBy(static item => item.Facts.Snapshot.RouteMetric)
            .ThenBy(static item => item.Id.InterfaceGuid)
            .ToImmutableArray();

        var safeMobile = classifications
            .Where(static item => item.IsSafeMobile)
            .OrderBy(static item => item.Facts.Snapshot.RouteMetric)
            .ThenBy(static item => item.Id.InterfaceGuid)
            .ToImmutableArray();

        var unknown = classifications
            .Where(static item =>
                item.Role == InterfaceRole.Unknown &&
                item.IsLinkActive &&
                item.Facts.Snapshot.HasDefaultRoute)
            .OrderBy(static item => item.Id.InterfaceGuid)
            .ToImmutableArray();

        var conflictingTunOrVpn = classifications
            .Where(static item =>
                item.IsLinkActive &&
                ((item.Facts.Snapshot.IsTunInterface && !item.Facts.Snapshot.IsExpectedV2rayNTun) ||
                 item.Facts.Snapshot.IsVpnInterface))
            .OrderBy(static item => item.Id.InterfaceGuid)
            .ToImmutableArray();

        var selectedCampus = campus
            .OrderByDescending(static item => item.Facts.Health.PublicHealth == HealthStatus.Healthy)
            .ThenBy(static item => item.Facts.Snapshot.RouteMetric)
            .ThenBy(static item => item.Id.InterfaceGuid)
            .FirstOrDefault();

        var selectedMobile = safeMobile.FirstOrDefault();

        var roleSignature = string.Join(
            '|',
            classifications
                .Where(static item =>
                    item.IsLinkActive &&
                    item.Role is InterfaceRole.Campus or
                        InterfaceRole.MobileCandidate or
                        InterfaceRole.Unknown)
                .OrderBy(static item => item.Id.InterfaceGuid)
                .Select(static item => string.Concat(
                    item.Id.InterfaceGuid.ToString("N"),
                    ":",
                    item.Role.ToString(),
                    ":",
                    item.CampusEvidence.ToString(),
                    ":",
                    item.MobileEvidence.ToString())));

        return new NetworkClassification(
            classifications,
            campus,
            safeMobile,
            unknown,
            conflictingTunOrVpn,
            selectedCampus,
            selectedMobile,
            roleSignature);
    }

    public static InterfaceClassification Classify(
        InterfaceFacts facts,
        InterfaceClassifierOptions options)
    {
        ArgumentNullException.ThrowIfNull(facts);
        ArgumentNullException.ThrowIfNull(options);

        var snapshot = facts.Snapshot;
        var isLinkActive =
            snapshot.OperationalStatus == InterfaceOperationalStatus.Up &&
            facts.Health.LinkHealth == HealthStatus.Healthy;

        if (snapshot.IsExpectedV2rayNTun)
        {
            return CreateIneligible(
                facts,
                InterfaceClassificationReason.ExpectedV2rayNTun,
                isLinkActive);
        }

        if (snapshot.IsTunInterface || snapshot.IsVpnInterface)
        {
            return CreateIneligible(
                facts,
                InterfaceClassificationReason.OtherTunOrVpn,
                isLinkActive);
        }

        if (snapshot.MediaType is NetworkMediaType.Loopback or
            NetworkMediaType.HyperVInternal or
            NetworkMediaType.OtherVirtual)
        {
            return CreateIneligible(
                facts,
                InterfaceClassificationReason.NonEgressVirtualInterface,
                isLinkActive);
        }

        var campusEvidence = CampusEvidence.None;
        if (snapshot.RememberedRole == RememberedInterfaceRole.Campus)
        {
            campusEvidence |= CampusEvidence.RememberedCampus;
        }

        if (facts.Health.CampusProbeHealth == HealthStatus.Healthy)
        {
            campusEvidence |= CampusEvidence.DirectedCampusProbe;
        }

        if (options.IsCampusSsid(snapshot.Ssid))
        {
            campusEvidence |= CampusEvidence.CampusSsid;
        }

        if (snapshot.MatchesRememberedCampusFingerprint)
        {
            campusEvidence |= CampusEvidence.RememberedCampusFingerprint;
        }

        var mobileEvidence = GetMobileEvidence(snapshot, options);

        if (campusEvidence != CampusEvidence.None)
        {
            return new InterfaceClassification(
                facts,
                InterfaceRole.Campus,
                GetPrimaryCampusReason(campusEvidence),
                campusEvidence,
                mobileEvidence,
                isLinkActive,
                IsSafeMobile: false);
        }

        if (snapshot.RememberedRole == RememberedInterfaceRole.Ignore)
        {
            return new InterfaceClassification(
                facts,
                InterfaceRole.Ignored,
                InterfaceClassificationReason.UserIgnored,
                CampusEvidence.None,
                mobileEvidence,
                isLinkActive,
                IsSafeMobile: false);
        }

        if (mobileEvidence != MobileEvidence.None)
        {
            var isSafeMobile =
                isLinkActive &&
                snapshot.HasDefaultRoute &&
                facts.Health.PublicHealth == HealthStatus.Healthy;

            return new InterfaceClassification(
                facts,
                InterfaceRole.MobileCandidate,
                GetPrimaryMobileReason(mobileEvidence),
                CampusEvidence.None,
                mobileEvidence,
                isLinkActive,
                isSafeMobile);
        }

        return new InterfaceClassification(
            facts,
            InterfaceRole.Unknown,
            InterfaceClassificationReason.NoReliableEvidence,
            CampusEvidence.None,
            MobileEvidence.None,
            isLinkActive,
            IsSafeMobile: false);
    }

    private static MobileEvidence GetMobileEvidence(
        InterfaceSnapshot snapshot,
        InterfaceClassifierOptions options)
    {
        var evidence = MobileEvidence.None;

        if (snapshot.RememberedRole == RememberedInterfaceRole.Mobile)
        {
            evidence |= MobileEvidence.RememberedMobile;
        }

        if (snapshot.MatchesRememberedMobileFingerprint)
        {
            evidence |= MobileEvidence.RememberedMobileFingerprint;
        }

        if (snapshot.MediaType == NetworkMediaType.WiFi &&
            !string.IsNullOrWhiteSpace(snapshot.Ssid) &&
            !options.IsCampusSsid(snapshot.Ssid))
        {
            evidence |= MobileEvidence.NonCampusWiFi;
        }

        if (snapshot.MediaType == NetworkMediaType.UsbTethering)
        {
            evidence |= MobileEvidence.UsbTethering;
        }

        return evidence;
    }

    private static InterfaceClassification CreateIneligible(
        InterfaceFacts facts,
        InterfaceClassificationReason reason,
        bool isLinkActive) =>
        new(
            facts,
            InterfaceRole.Ineligible,
            reason,
            CampusEvidence.None,
            MobileEvidence.None,
            isLinkActive,
            IsSafeMobile: false);

    private static InterfaceClassificationReason GetPrimaryCampusReason(CampusEvidence evidence)
    {
        if (evidence.HasFlag(CampusEvidence.RememberedCampus))
        {
            return InterfaceClassificationReason.RememberedCampus;
        }

        if (evidence.HasFlag(CampusEvidence.DirectedCampusProbe))
        {
            return InterfaceClassificationReason.DirectedCampusProbeSucceeded;
        }

        if (evidence.HasFlag(CampusEvidence.CampusSsid))
        {
            return InterfaceClassificationReason.CampusSsidMatched;
        }

        return InterfaceClassificationReason.CampusFingerprintMatched;
    }

    private static InterfaceClassificationReason GetPrimaryMobileReason(MobileEvidence evidence)
    {
        if (evidence.HasFlag(MobileEvidence.RememberedMobile))
        {
            return InterfaceClassificationReason.RememberedMobile;
        }

        if (evidence.HasFlag(MobileEvidence.RememberedMobileFingerprint))
        {
            return InterfaceClassificationReason.MobileFingerprintMatched;
        }

        if (evidence.HasFlag(MobileEvidence.NonCampusWiFi))
        {
            return InterfaceClassificationReason.NonCampusWiFiCandidate;
        }

        return InterfaceClassificationReason.UsbTetheringCandidate;
    }
}
