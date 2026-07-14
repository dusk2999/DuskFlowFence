using System.Collections.Immutable;

namespace DuskFlowFence.Domain;

public enum SafetyInvariantId
{
    Inv01CoreCannotUseCampusWithoutOverride,
    Inv02ProtectedProxyRequiresSelectedMobile,
    Inv03CampusDirectRequiresExplicitPolicy,
    Inv04Ipv6FailsWithoutMobileOrOverride,
    Inv05ExternalDnsNeverUsesPlainCampusDns,
    Inv06UncertainTransitionsRemainGuarded,
    Inv07OverrideBelongsToCurrentOutage,
    Inv08ConflictNeverAllowsSensitiveTraffic,
    Inv09RecoveryHasOrderedActions,
    Inv10BaselineStatesDoNotRetainPolicyControl,
}

public sealed record PolicyInvariantViolation(
    SafetyInvariantId Invariant,
    string Message);

public static class PolicyInvariantValidator
{
    public static ImmutableArray<PolicyInvariantViolation> Validate(PolicySnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        var violations = ImmutableArray.CreateBuilder<PolicyInvariantViolation>();
        var isOverride = snapshot.State == ProtectionState.CampusOverride;
        var hasMobile = snapshot.Network.SelectedMobileInterface is not null;

        if (snapshot.Transition.To != snapshot.State ||
            snapshot.Transition.Generation != snapshot.Generation)
        {
            Add(
                violations,
                SafetyInvariantId.Inv06UncertainTransitionsRemainGuarded,
                "The recorded transition does not match the policy state or generation.");
        }

        if (!isOverride && snapshot.Traffic.ProxyAndNode.Action == TrafficAction.UseCampus)
        {
            Add(
                violations,
                SafetyInvariantId.Inv01CoreCannotUseCampusWithoutOverride,
                "Proxy or node traffic uses a campus interface without an active override.");
        }

        if (snapshot.State == ProtectionState.Protected &&
            (!hasMobile ||
             snapshot.Traffic.ProxyAndNode.Action != TrafficAction.UseSelectedMobile ||
             snapshot.Traffic.ProxyAndNode.InterfaceId !=
             snapshot.Network.SelectedMobileInterface?.Id ||
             snapshot.Traffic.ExternalDns.Action != TrafficAction.UseMobileDoh ||
             snapshot.Traffic.ExternalDns.InterfaceId !=
             snapshot.Network.SelectedMobileInterface?.Id ||
             snapshot.Traffic.Ipv6.Action != TrafficAction.UseSelectedMobile ||
             snapshot.Traffic.Ipv6.InterfaceId !=
             snapshot.Network.SelectedMobileInterface?.Id))
        {
            Add(
                violations,
                SafetyInvariantId.Inv02ProtectedProxyRequiresSelectedMobile,
                "Protected proxy traffic is not bound to the selected mobile interface.");
        }

        if (snapshot.Traffic.DirectPublicIpv4.Action == TrafficAction.UseCampus &&
            snapshot.State is not ProtectionState.Protected and
            not ProtectionState.MobileLostBlocked and
            not ProtectionState.CampusOverride and
            not ProtectionState.NodeFaultBlocked)
        {
            Add(
                violations,
                SafetyInvariantId.Inv03CampusDirectRequiresExplicitPolicy,
                "Public direct traffic uses campus in a state that does not explicitly allow it.");
        }

        if (!hasMobile && !isOverride &&
            snapshot.State is not ProtectionState.Idle and not ProtectionState.Observing &&
            snapshot.Traffic.Ipv6.Action != TrafficAction.Block)
        {
            Add(
                violations,
                SafetyInvariantId.Inv04Ipv6FailsWithoutMobileOrOverride,
                "IPv6 is not blocked while no safe mobile interface or override exists.");
        }

        if (!isOverride && snapshot.Traffic.Ipv6.Action == TrafficAction.UseCampus)
        {
            Add(
                violations,
                SafetyInvariantId.Inv04Ipv6FailsWithoutMobileOrOverride,
                "IPv6 uses a campus interface without an active outage override.");
        }

        if (snapshot.Traffic.ExternalDns.Action is
            TrafficAction.UseCampus or
            TrafficAction.UseCampusInternalDns)
        {
            Add(
                violations,
                SafetyInvariantId.Inv05ExternalDnsNeverUsesPlainCampusDns,
                "External DNS was assigned a non-DoH campus action.");
        }

        else if (!isOverride &&
                 snapshot.Traffic.ExternalDns.Action == TrafficAction.UseCampusDoh)
        {
            Add(
                violations,
                SafetyInvariantId.Inv05ExternalDnsNeverUsesPlainCampusDns,
                "External DoH uses a campus interface without an active outage override.");
        }

        if (snapshot.State is ProtectionState.Arming or
            ProtectionState.ConflictBlocked or
            ProtectionState.Recovering)
        {
            if (AllowsSensitiveTraffic(snapshot.Traffic) ||
                !HasAction(snapshot, PolicyActionKind.TightenSensitiveTraffic))
            {
                Add(
                    violations,
                    SafetyInvariantId.Inv06UncertainTransitionsRemainGuarded,
                    "An uncertain or recovery state allows sensitive traffic or lacks a tightening action.");
            }
        }

        if ((snapshot.State == ProtectionState.CampusOverride &&
             (snapshot.CampusOverride is null ||
              snapshot.ActiveOutageId is null ||
              hasMobile)) ||
            (snapshot.CampusOverride is not null &&
             (snapshot.ActiveOutageId is null ||
              snapshot.CampusOverride.OutageId != snapshot.ActiveOutageId ||
              snapshot.State != ProtectionState.CampusOverride)))
        {
            Add(
                violations,
                SafetyInvariantId.Inv07OverrideBelongsToCurrentOutage,
                "The campus override is not scoped to the current mobile outage.");
        }


        foreach (var decision in snapshot.Traffic.All)
        {
            if (decision.Action is TrafficAction.UseSelectedMobile or TrafficAction.UseMobileDoh)
            {
                if (decision.InterfaceId is null ||
                    decision.InterfaceId != snapshot.Network.SelectedMobileInterface?.Id)
                {
                    Add(
                        violations,
                        SafetyInvariantId.Inv02ProtectedProxyRequiresSelectedMobile,
                        "A mobile allow action is not traceable to the selected safe mobile interface.");
                }
            }

            if (decision.Action is TrafficAction.UseCampus or
                TrafficAction.UseCampusInternalDns or
                TrafficAction.UseCampusDoh)
            {
                var isKnownCampusInterface = snapshot.Network.CampusInterfaces.Any(
                    item => item.Id == decision.InterfaceId);
                if (decision.InterfaceId is null || !isKnownCampusInterface)
                {
                    Add(
                        violations,
                        SafetyInvariantId.Inv03CampusDirectRequiresExplicitPolicy,
                        "A campus allow action is not traceable to a positively identified campus interface.");
                }
            }
        }

        if (snapshot.State == ProtectionState.ConflictBlocked &&
            AllowsSensitiveTraffic(snapshot.Traffic))
        {
            Add(
                violations,
                SafetyInvariantId.Inv08ConflictNeverAllowsSensitiveTraffic,
                "Conflict state contains a sensitive traffic allow action.");
        }

        if (snapshot.State == ProtectionState.Recovering &&
            (!HasAction(snapshot, PolicyActionKind.BeginRecovery) ||
             !HasAction(snapshot, PolicyActionKind.RestoreBaseline) ||
             !IsActionOrderedBefore(
                 snapshot,
                 PolicyActionKind.TightenSensitiveTraffic,
                 PolicyActionKind.RestoreBaseline)))
        {
            Add(
                violations,
                SafetyInvariantId.Inv09RecoveryHasOrderedActions,
                "Recovery actions are absent or run before the guard is tightened.");
        }

        if (snapshot.State is ProtectionState.Idle or ProtectionState.Observing)
        {
            if (snapshot.Traffic.All.Any(static decision =>
                    decision.Action != TrafficAction.Baseline) ||
                snapshot.CampusOverride is not null ||
                snapshot.ActiveOutageId is not null)
            {
                Add(
                    violations,
                    SafetyInvariantId.Inv10BaselineStatesDoNotRetainPolicyControl,
                    "A baseline state retains an active traffic decision, outage, or override.");
            }
        }

        if (snapshot.PromptRequired &&
            !IsActionOrderedBefore(
                snapshot,
                PolicyActionKind.TightenSensitiveTraffic,
                PolicyActionKind.ShowMobileOutagePrompt))
        {
            Add(
                violations,
                SafetyInvariantId.Inv06UncertainTransitionsRemainGuarded,
                "The outage prompt can be shown before the fail-closed guard is applied.");
        }

        return violations.ToImmutable();
    }

    public static void EnsureValid(PolicySnapshot snapshot)
    {
        var violations = Validate(snapshot);
        if (!violations.IsEmpty)
        {
            throw new InvalidOperationException(
                string.Join(
                    Environment.NewLine,
                    violations.Select(static item =>
                        $"{item.Invariant}: {item.Message}")));
        }
    }

    private static bool AllowsSensitiveTraffic(TrafficPolicy traffic) =>
        IsAllow(traffic.ProxyAndNode.Action) ||
        IsAllow(traffic.ExternalDns.Action) ||
        IsAllow(traffic.Ipv6.Action);

    private static bool IsAllow(TrafficAction action) =>
        action is TrafficAction.UseCampus or
            TrafficAction.UseSelectedMobile or
            TrafficAction.UseMobileDoh or
            TrafficAction.UseCampusDoh;

    private static bool HasAction(
        PolicySnapshot snapshot,
        PolicyActionKind actionKind) =>
        snapshot.Actions.Any(item => item.Kind == actionKind);

    private static bool IsActionOrderedBefore(
        PolicySnapshot snapshot,
        PolicyActionKind first,
        PolicyActionKind second)
    {
        var firstAction = snapshot.Actions.FirstOrDefault(item => item.Kind == first);
        var secondAction = snapshot.Actions.FirstOrDefault(item => item.Kind == second);
        return firstAction is not null &&
            secondAction is not null &&
            firstAction.Sequence < secondAction.Sequence;
    }

    private static void Add(
        ImmutableArray<PolicyInvariantViolation>.Builder violations,
        SafetyInvariantId invariant,
        string message) =>
        violations.Add(new PolicyInvariantViolation(invariant, message));
}
