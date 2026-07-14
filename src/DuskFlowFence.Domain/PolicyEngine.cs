using System.Collections.Immutable;

namespace DuskFlowFence.Domain;

public static class PolicyEngine
{
    public static PolicyEvaluationResult Evaluate(PolicyEvaluationRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(request.Facts);
        ArgumentNullException.ThrowIfNull(request.PreviousContext);
        ArgumentNullException.ThrowIfNull(request.Settings);
        ArgumentNullException.ThrowIfNull(request.Command);

        var facts = request.Facts;
        var previous = request.PreviousContext;
        var command = request.Command;

        if (facts.Generation <= previous.LastGeneration)
        {
            throw new ArgumentOutOfRangeException(
                nameof(request),
                facts.Generation,
                "A policy generation must be greater than the previously committed generation.");
        }

        var classification = InterfaceClassifier.Classify(
            facts.Network,
            request.Settings.ClassifierOptions);

        var reasons = new List<PolicyReasonCode>();
        var conflicts = facts.Conflicts.IsDefault
            ? ImmutableArray<PolicyConflict>.Empty
            : facts.Conflicts;

        var hasExplicitConflict = !conflicts.IsEmpty;
        var v2rayConflict = facts.V2rayNStatus is
            V2rayNRuntimeStatus.UnsupportedVersion or
            V2rayNRuntimeStatus.UnsupportedTopology or
            V2rayNRuntimeStatus.Unknown;
        var hasBlockingConflict =
            hasExplicitConflict ||
            v2rayConflict ||
            classification.HasUnknownEgress ||
            classification.HasConflictingTunOrVpn;

        var selectedMobileId = classification.SelectedMobileInterface?.Id;
        var mobileRecovered =
            previous.ActiveOutageId is not null &&
            classification.HasSafeMobile;
        var mobileInterfaceChanged =
            previous.LastSelectedMobileInterface is not null &&
            selectedMobileId is not null &&
            previous.LastSelectedMobileInterface != selectedMobileId;

        var lastOutageEpoch = previous.LastOutageEpoch;
        var activeOutageId = previous.ActiveOutageId;
        var campusOverride = previous.CampusOverride;
        var promptState = previous.PromptState;
        var lastPromptAt = previous.LastPromptAt;

        var v2rayCanProtect = facts.V2rayNStatus is
            V2rayNRuntimeStatus.Ready or
            V2rayNRuntimeStatus.ConfigurationChanging;
        var protectionPrerequisitesPresent =
            facts.ProtectionSessionRequested &&
            classification.HasCampus &&
            v2rayCanProtect;

        if (!protectionPrerequisitesPresent || classification.HasSafeMobile)
        {
            if (campusOverride is not null)
            {
                AddReason(reasons, PolicyReasonCode.CampusOverrideRevoked);
            }

            activeOutageId = null;
            campusOverride = null;
            promptState = null;
        }

        if (mobileRecovered)
        {
            AddReason(reasons, PolicyReasonCode.MobileRecovered);
        }

        if (hasBlockingConflict && campusOverride is not null)
        {
            campusOverride = null;
            promptState = promptState is null
                ? null
                : promptState with
                {
                    IsHandled = false,
                    AutomaticPromptEmitted = false,
                    PromptPending = true,
                };
            AddReason(reasons, PolicyReasonCode.CampusOverrideRevoked);
        }

        var canCreateOutage =
            protectionPrerequisitesPresent &&
            facts.V2rayNStatus == V2rayNRuntimeStatus.Ready &&
            !classification.HasSafeMobile &&
            !hasBlockingConflict;

        if (canCreateOutage)
        {
            var topologyChangedDuringBlockedOutage =
                activeOutageId is not null &&
                campusOverride is null &&
                promptState is not null &&
                !StringComparer.Ordinal.Equals(
                    promptState.RoleSignature,
                    classification.RoleSignature);

            if (activeOutageId is null || topologyChangedDuringBlockedOutage)
            {
                lastOutageEpoch++;
                activeOutageId = new OutageId(lastOutageEpoch);
                campusOverride = null;
                promptState = new OutagePromptState(
                    activeOutageId.Value,
                    classification.RoleSignature,
                    IsHandled: false,
                    AutomaticPromptEmitted: false,
                    PromptPending: true);
            }
            else if (promptState is null || promptState.OutageId != activeOutageId)
            {
                promptState = new OutagePromptState(
                    activeOutageId.Value,
                    classification.RoleSignature,
                    IsHandled: false,
                    AutomaticPromptEmitted: false,
                    PromptPending: true);
            }
            else if (!StringComparer.Ordinal.Equals(
                         promptState.RoleSignature,
                         classification.RoleSignature))
            {
                promptState = promptState with
                {
                    RoleSignature = classification.RoleSignature,
                };
            }
        }

        var manualPromptRequested = false;
        ApplyCommand(
            request.Command,
            facts,
            classification,
            hasBlockingConflict,
            ref activeOutageId,
            ref campusOverride,
            ref promptState,
            ref manualPromptRequested,
            reasons);

        var state = DetermineState(
            facts,
            previous,
            classification,
            hasExplicitConflict,
            mobileRecovered,
            mobileInterfaceChanged,
            activeOutageId,
            campusOverride,
            out var primaryReason);
        AddReason(reasons, primaryReason);

        var promptRequired = false;
        if (state == ProtectionState.MobileLostBlocked &&
            activeOutageId is not null &&
            promptState is not null)
        {
            if (manualPromptRequested)
            {
                promptRequired = true;
            }
            else if (promptState.IsHandled || promptState.AutomaticPromptEmitted)
            {
                AddReason(reasons, PolicyReasonCode.PromptAlreadyHandled);
            }
            else if (promptState.PromptPending)
            {
                var cooldownElapsed =
                    lastPromptAt is null ||
                    facts.ObservedAt - lastPromptAt.Value >= request.Settings.PromptCooldown;

                if (cooldownElapsed)
                {
                    promptRequired = true;
                }
                else
                {
                    AddReason(reasons, PolicyReasonCode.PromptSuppressedByCooldown);
                }
            }

            if (promptRequired)
            {
                promptState = promptState with
                {
                    AutomaticPromptEmitted = true,
                    PromptPending = false,
                };
                lastPromptAt = facts.ObservedAt;
                AddReason(reasons, PolicyReasonCode.PromptRequired);
            }
        }

        var campusPublicHealthy = classification.CampusInterfaces.Any(
            static item => item.Facts.Health.PublicHealth == HealthStatus.Healthy);
        var traffic = BuildTrafficPolicy(
            state,
            primaryReason,
            classification,
            campusPublicHealthy);

        var overrideWasRevoked =
            previous.CampusOverride is not null &&
            campusOverride is null;
        var runtimeUnchanged =
            !string.IsNullOrWhiteSpace(facts.RuntimeFingerprint) &&
            string.Equals(
                previous.LastRuntimeFingerprint,
                facts.RuntimeFingerprint,
                StringComparison.Ordinal) &&
            previous.LastRuntimeReconfigurationEpoch ==
                facts.RuntimeReconfigurationEpoch;
        var reuseStableRuntime =
            command.Kind == PolicyCommandKind.None &&
            !overrideWasRevoked &&
            !promptRequired &&
            state == previous.State &&
            state is (ProtectionState.Protected or
                ProtectionState.CampusPublicDegraded or
                ProtectionState.MobileLostBlocked or
                ProtectionState.CampusOverride or
                ProtectionState.NodeFaultBlocked) &&
            runtimeUnchanged;
        var relaxArmedRuntimeOnly =
            command.Kind == PolicyCommandKind.None &&
            !overrideWasRevoked &&
            previous.State == ProtectionState.Arming &&
            state is (ProtectionState.Protected or
                ProtectionState.CampusPublicDegraded) &&
            facts.SafetyComponentsVerified &&
            !facts.RequiresArming &&
            runtimeUnchanged;
        var actions = BuildActions(
            state,
            primaryReason,
            facts,
            previous,
            classification,
            promptRequired,
            overrideWasRevoked,
            reuseStableRuntime,
            relaxArmedRuntimeOnly);

        var canOfferCampusOverride =
            state == ProtectionState.MobileLostBlocked &&
            classification.HasCampus &&
            activeOutageId is not null &&
            !hasBlockingConflict;

        var snapshot = new PolicySnapshot(
            facts.Generation,
            facts.ObservedAt,
            state,
            new ProtectionStateTransition(
                previous.State,
                state,
                primaryReason,
                facts.Generation,
                facts.ObservedAt),
            primaryReason,
            reasons.Distinct().ToImmutableArray(),
            classification,
            traffic,
            actions,
            activeOutageId,
            campusOverride,
            promptRequired,
            canOfferCampusOverride,
            IsHighRisk: state == ProtectionState.CampusOverride);

        PolicyInvariantValidator.EnsureValid(snapshot);

        var nextContext = new PolicyContext(
            facts.Generation,
            state,
            lastOutageEpoch,
            activeOutageId,
            campusOverride,
            promptState,
            lastPromptAt,
            classification.RoleSignature,
            selectedMobileId,
            facts.RuntimeFingerprint,
            facts.RuntimeReconfigurationEpoch);

        return new PolicyEvaluationResult(snapshot, nextContext);
    }

    private static void ApplyCommand(
        PolicyCommand command,
        ProtectionFacts facts,
        NetworkClassification classification,
        bool hasBlockingConflict,
        ref OutageId? activeOutageId,
        ref CampusOverrideLease? campusOverride,
        ref OutagePromptState? promptState,
        ref bool manualPromptRequested,
        ICollection<PolicyReasonCode> reasons)
    {
        if (command.Kind == PolicyCommandKind.None)
        {
            return;
        }

        if (activeOutageId is not OutageId currentOutageId ||
            command.OutageId != currentOutageId)
        {
            AddReason(reasons, PolicyReasonCode.StaleOutageCommand);
            return;
        }

        switch (command.Kind)
        {
            case PolicyCommandKind.AuthorizeCampusForCurrentOutage:
                if (classification.HasCampus &&
                    !classification.HasSafeMobile &&
                    facts.V2rayNStatus == V2rayNRuntimeStatus.Ready &&
                    !hasBlockingConflict)
                {
                    campusOverride = new CampusOverrideLease(
                        currentOutageId,
                        facts.ObservedAt);
                    promptState = promptState is null
                        ? null
                        : promptState with
                        {
                            IsHandled = true,
                            PromptPending = false,
                        };
                    AddReason(reasons, PolicyReasonCode.CampusOverrideGranted);
                }
                else
                {
                    AddReason(reasons, PolicyReasonCode.StaleOutageCommand);
                }

                break;

            case PolicyCommandKind.ContinueBlocking:
            case PolicyCommandKind.DismissPrompt:
                promptState = promptState is null
                    ? null
                    : promptState with
                    {
                        IsHandled = true,
                        PromptPending = false,
                    };
                break;

            case PolicyCommandKind.ReopenBlockedStatePrompt:
                promptState = promptState is null
                    ? null
                    : promptState with
                    {
                        IsHandled = false,
                        PromptPending = true,
                    };
                manualPromptRequested = true;
                break;

            case PolicyCommandKind.RevokeCampusOverride:
                campusOverride = null;
                promptState = promptState is null
                    ? null
                    : promptState with
                    {
                        IsHandled = false,
                        AutomaticPromptEmitted = false,
                        PromptPending = true,
                    };
                manualPromptRequested = true;
                AddReason(reasons, PolicyReasonCode.CampusOverrideRevoked);
                break;

            default:
                throw new ArgumentOutOfRangeException(
                    nameof(command),
                    command.Kind,
                    "Unsupported policy command.");
        }
    }

    private static ProtectionState DetermineState(
        ProtectionFacts facts,
        PolicyContext previous,
        NetworkClassification classification,
        bool hasExplicitConflict,
        bool mobileRecovered,
        bool mobileInterfaceChanged,
        OutageId? activeOutageId,
        CampusOverrideLease? campusOverride,
        out PolicyReasonCode reason)
    {
        if (facts.RecoveryStatus is RecoveryStatus.InProgress or
            RecoveryStatus.Failed ||
            facts.RecoveryStatus == RecoveryStatus.Required &&
            !facts.ProtectionSessionRequested)
        {
            reason = facts.RecoveryStatus == RecoveryStatus.Failed
                ? PolicyReasonCode.RecoveryFailed
                : facts.RecoveryStatus == RecoveryStatus.InProgress
                    ? PolicyReasonCode.RecoveryInProgress
                    : PolicyReasonCode.RecoveryRequired;
            return ProtectionState.Recovering;
        }

        if (!facts.ProtectionSessionRequested)
        {
            if (RequiresRecovery(previous.State, facts.RecoveryStatus))
            {
                reason = PolicyReasonCode.RecoveryRequired;
                return ProtectionState.Recovering;
            }

            reason = PolicyReasonCode.NoActiveProtectionSession;
            return ProtectionState.Idle;
        }

        if (!classification.HasCampus)
        {
            if (RequiresRecovery(previous.State, facts.RecoveryStatus))
            {
                reason = PolicyReasonCode.RecoveryRequired;
                return ProtectionState.Recovering;
            }

            reason = PolicyReasonCode.CampusNotDetected;
            return ProtectionState.Observing;
        }

        if (facts.V2rayNStatus is V2rayNRuntimeStatus.NotRunning or
            V2rayNRuntimeStatus.TunDisabled)
        {
            if (RequiresRecovery(previous.State, facts.RecoveryStatus))
            {
                reason = PolicyReasonCode.RecoveryRequired;
                return ProtectionState.Recovering;
            }

            reason = facts.V2rayNStatus == V2rayNRuntimeStatus.NotRunning
                ? PolicyReasonCode.WaitingForV2rayN
                : PolicyReasonCode.WaitingForTun;
            return ProtectionState.Observing;
        }

        if (facts.V2rayNStatus == V2rayNRuntimeStatus.UnsupportedVersion)
        {
            reason = PolicyReasonCode.UnsupportedV2rayNVersion;
            return ProtectionState.ConflictBlocked;
        }

        if (facts.V2rayNStatus == V2rayNRuntimeStatus.UnsupportedTopology)
        {
            reason = PolicyReasonCode.UnsupportedV2rayNTopology;
            return ProtectionState.ConflictBlocked;
        }

        if (facts.V2rayNStatus == V2rayNRuntimeStatus.Unknown)
        {
            reason = PolicyReasonCode.UnknownV2rayNState;
            return ProtectionState.ConflictBlocked;
        }

        if (classification.HasConflictingTunOrVpn)
        {
            reason = PolicyReasonCode.ConflictingTunOrVpn;
            return ProtectionState.ConflictBlocked;
        }

        if (classification.HasUnknownEgress)
        {
            reason = PolicyReasonCode.UnknownInterface;
            return ProtectionState.ConflictBlocked;
        }

        if (hasExplicitConflict)
        {
            reason = PolicyReasonCode.ExplicitConflict;
            return ProtectionState.ConflictBlocked;
        }

        if (facts.V2rayNStatus == V2rayNRuntimeStatus.ConfigurationChanging)
        {
            reason = PolicyReasonCode.ArmingRequired;
            return ProtectionState.Arming;
        }

        if (!classification.HasSafeMobile)
        {
            var overrideIsCurrent =
                activeOutageId is not null &&
                campusOverride?.OutageId == activeOutageId;

            reason = overrideIsCurrent
                ? PolicyReasonCode.CampusOverrideActive
                : PolicyReasonCode.MobileUnavailable;
            return overrideIsCurrent
                ? ProtectionState.CampusOverride
                : ProtectionState.MobileLostBlocked;
        }

        if (facts.NodeHealth == ProxyNodeHealth.Unhealthy)
        {
            reason = PolicyReasonCode.NodeUnhealthy;
            return ProtectionState.NodeFaultBlocked;
        }

        if (facts.NodeHealth == ProxyNodeHealth.Unknown)
        {
            reason = PolicyReasonCode.NodeHealthUnknown;
            return ProtectionState.Arming;
        }

        if (mobileRecovered)
        {
            reason = PolicyReasonCode.MobileRecovered;
            return ProtectionState.Arming;
        }

        if (mobileInterfaceChanged)
        {
            reason = PolicyReasonCode.MobileInterfaceChanged;
            return ProtectionState.Arming;
        }

        if (previous.State is ProtectionState.Idle or
            ProtectionState.Observing or
            ProtectionState.Recovering or
            ProtectionState.ConflictBlocked or
            ProtectionState.NodeFaultBlocked)
        {
            reason = PolicyReasonCode.ArmingRequired;
            return ProtectionState.Arming;
        }

        if (facts.RequiresArming || !facts.SafetyComponentsVerified)
        {
            reason = facts.RequiresArming
                ? PolicyReasonCode.ArmingRequired
                : PolicyReasonCode.SafetyComponentsNotVerified;
            return ProtectionState.Arming;
        }

        var campusPublicHealthy = classification.CampusInterfaces.Any(
            static item => item.Facts.Health.PublicHealth == HealthStatus.Healthy);

        reason = campusPublicHealthy
            ? PolicyReasonCode.ProtectedWithDualEgress
            : PolicyReasonCode.CampusPublicUnavailable;
        return campusPublicHealthy
            ? ProtectionState.Protected
            : ProtectionState.CampusPublicDegraded;
    }

    private static TrafficPolicy BuildTrafficPolicy(
        ProtectionState state,
        PolicyReasonCode reason,
        NetworkClassification classification,
        bool campusPublicHealthy)
    {
        var campusId = classification.SelectedCampusInterface?.Id;
        var mobileId = classification.SelectedMobileInterface?.Id;

        TrafficDecision Decision(
            TrafficClass trafficClass,
            TrafficAction action,
            NetworkInterfaceId? interfaceId = null,
            PolicyReasonCode? decisionReason = null) =>
            new(trafficClass, action, interfaceId, decisionReason ?? reason);

        if (state is ProtectionState.Idle or ProtectionState.Observing)
        {
            return new TrafficPolicy(
                Decision(TrafficClass.CampusInternalIpv4, TrafficAction.Baseline),
                Decision(TrafficClass.CampusInternalDns, TrafficAction.Baseline),
                Decision(TrafficClass.DirectPublicIpv4, TrafficAction.Baseline),
                Decision(TrafficClass.ProxyAndNode, TrafficAction.Baseline),
                Decision(TrafficClass.ExternalDns, TrafficAction.Baseline),
                Decision(TrafficClass.Ipv6, TrafficAction.Baseline));
        }

        var campusInternalIpv4 = campusId is null
            ? Decision(TrafficClass.CampusInternalIpv4, TrafficAction.Block)
            : Decision(TrafficClass.CampusInternalIpv4, TrafficAction.UseCampus, campusId);
        var campusInternalDns = campusId is null
            ? Decision(TrafficClass.CampusInternalDns, TrafficAction.Block)
            : Decision(
                TrafficClass.CampusInternalDns,
                TrafficAction.UseCampusInternalDns,
                campusId);

        return state switch
        {
            ProtectionState.Protected => new TrafficPolicy(
                campusInternalIpv4,
                campusInternalDns,
                Decision(TrafficClass.DirectPublicIpv4, TrafficAction.UseCampus, campusId),
                Decision(TrafficClass.ProxyAndNode, TrafficAction.UseSelectedMobile, mobileId),
                Decision(TrafficClass.ExternalDns, TrafficAction.UseMobileDoh, mobileId),
                Decision(TrafficClass.Ipv6, TrafficAction.UseSelectedMobile, mobileId)),

            ProtectionState.CampusPublicDegraded => new TrafficPolicy(
                campusInternalIpv4,
                campusInternalDns,
                Decision(TrafficClass.DirectPublicIpv4, TrafficAction.UseSelectedMobile, mobileId),
                Decision(TrafficClass.ProxyAndNode, TrafficAction.UseSelectedMobile, mobileId),
                Decision(TrafficClass.ExternalDns, TrafficAction.UseMobileDoh, mobileId),
                Decision(TrafficClass.Ipv6, TrafficAction.UseSelectedMobile, mobileId)),

            ProtectionState.MobileLostBlocked => new TrafficPolicy(
                campusInternalIpv4,
                campusInternalDns,
                campusPublicHealthy
                    ? Decision(TrafficClass.DirectPublicIpv4, TrafficAction.UseCampus, campusId)
                    : Decision(TrafficClass.DirectPublicIpv4, TrafficAction.Block),
                Decision(
                    TrafficClass.ProxyAndNode,
                    TrafficAction.Block,
                    decisionReason: PolicyReasonCode.MobileUnavailable),
                Decision(
                    TrafficClass.ExternalDns,
                    TrafficAction.ReturnServFail,
                    decisionReason: PolicyReasonCode.MobileUnavailable),
                Decision(
                    TrafficClass.Ipv6,
                    TrafficAction.Block,
                    decisionReason: PolicyReasonCode.MobileUnavailable)),

            ProtectionState.CampusOverride => new TrafficPolicy(
                campusInternalIpv4,
                campusInternalDns,
                Decision(TrafficClass.DirectPublicIpv4, TrafficAction.UseCampus, campusId),
                Decision(TrafficClass.ProxyAndNode, TrafficAction.UseCampus, campusId),
                Decision(TrafficClass.ExternalDns, TrafficAction.UseCampusDoh, campusId),
                Decision(TrafficClass.Ipv6, TrafficAction.UseCampus, campusId)),

            ProtectionState.NodeFaultBlocked => new TrafficPolicy(
                campusInternalIpv4,
                campusInternalDns,
                campusPublicHealthy
                    ? Decision(TrafficClass.DirectPublicIpv4, TrafficAction.UseCampus, campusId)
                    : Decision(TrafficClass.DirectPublicIpv4, TrafficAction.UseSelectedMobile, mobileId),
                Decision(
                    TrafficClass.ProxyAndNode,
                    TrafficAction.Block,
                    decisionReason: PolicyReasonCode.NodeUnhealthy),
                Decision(TrafficClass.ExternalDns, TrafficAction.UseMobileDoh, mobileId),
                Decision(TrafficClass.Ipv6, TrafficAction.UseSelectedMobile, mobileId)),

            _ => new TrafficPolicy(
                campusInternalIpv4,
                campusInternalDns,
                Decision(TrafficClass.DirectPublicIpv4, TrafficAction.Block),
                Decision(TrafficClass.ProxyAndNode, TrafficAction.Block),
                Decision(TrafficClass.ExternalDns, TrafficAction.ReturnServFail),
                Decision(TrafficClass.Ipv6, TrafficAction.Block)),
        };
    }

    private static ImmutableArray<PolicyAction> BuildActions(
        ProtectionState state,
        PolicyReasonCode reason,
        ProtectionFacts facts,
        PolicyContext previous,
        NetworkClassification classification,
        bool promptRequired,
        bool overrideWasRevoked,
        bool reuseStableRuntime,
        bool relaxArmedRuntimeOnly)
    {
        var actions = ImmutableArray.CreateBuilder<PolicyAction>();

        void Add(
            int sequence,
            PolicyActionPhase phase,
            PolicyActionKind kind,
            PolicyReasonCode? actionReason = null) =>
            actions.Add(new PolicyAction(sequence, phase, kind, actionReason ?? reason));

        if (state is ProtectionState.Idle or ProtectionState.Observing)
        {
            if (previous.State == ProtectionState.Recovering &&
                facts.RecoveryStatus == RecoveryStatus.Completed)
            {
                Add(
                    70,
                    PolicyActionPhase.RemoveGuards,
                    PolicyActionKind.RemoveSessionGuards);
            }

            Add(80, PolicyActionPhase.RemoveGuards, PolicyActionKind.KeepBaseline);
            Add(99, PolicyActionPhase.Notify, PolicyActionKind.PublishStatus);
            return actions.ToImmutable();
        }

        if (reuseStableRuntime)
        {
            AddNotifications();
            return actions.ToImmutable();
        }

        if (relaxArmedRuntimeOnly)
        {
            Add(50, PolicyActionPhase.Relax, PolicyActionKind.RelaxVerifiedPaths);
            AddNotifications();
            return actions.ToImmutable();
        }

        Add(10, PolicyActionPhase.Tighten, PolicyActionKind.TightenSensitiveTraffic);
        Add(
            20,
            PolicyActionPhase.TerminateDisallowedConnections,
            PolicyActionKind.TerminateDisallowedManagedConnections);

        if (overrideWasRevoked)
        {
            Add(
                25,
                PolicyActionPhase.TerminateDisallowedConnections,
                PolicyActionKind.RevokeCampusOverride,
                PolicyReasonCode.CampusOverrideRevoked);
        }

        if (state == ProtectionState.Recovering)
        {
            Add(30, PolicyActionPhase.Configure, PolicyActionKind.BeginRecovery);
            Add(60, PolicyActionPhase.Restore, PolicyActionKind.RestoreBaseline);
        }
        else
        {
            Add(30, PolicyActionPhase.Configure, PolicyActionKind.ConfigureTrafficMatrix);
            if (state != ProtectionState.ConflictBlocked)
            {
                Add(31, PolicyActionPhase.Configure, PolicyActionKind.ConfigureDirectRelay);
                Add(32, PolicyActionPhase.Configure, PolicyActionKind.ConfigureDnsBroker);
                Add(33, PolicyActionPhase.Configure, PolicyActionKind.ConfigureV2rayN);
            }

            if (state is ProtectionState.Arming or
                ProtectionState.Protected or
                ProtectionState.CampusPublicDegraded or
                ProtectionState.MobileLostBlocked or
                ProtectionState.CampusOverride or
                ProtectionState.NodeFaultBlocked)
            {
                Add(40, PolicyActionPhase.Verify, PolicyActionKind.VerifyBoundEgress);
            }

            if (state == ProtectionState.CampusOverride)
            {
                Add(
                    50,
                    PolicyActionPhase.Relax,
                    PolicyActionKind.RelaxCampusOverridePaths,
                    PolicyReasonCode.CampusOverrideActive);
            }
            else if (state is ProtectionState.Protected or
                ProtectionState.CampusPublicDegraded or
                ProtectionState.MobileLostBlocked or
                ProtectionState.NodeFaultBlocked)
            {
                Add(50, PolicyActionPhase.Relax, PolicyActionKind.RelaxVerifiedPaths);
            }
        }

        AddNotifications();
        return actions.ToImmutable();

        void AddNotifications()
        {
            if (promptRequired)
            {
                Add(
                    90,
                    PolicyActionPhase.Notify,
                    PolicyActionKind.ShowMobileOutagePrompt,
                    PolicyReasonCode.PromptRequired);
            }

            if (state == ProtectionState.ConflictBlocked && classification.HasUnknownEgress)
            {
                Add(
                    91,
                    PolicyActionPhase.Notify,
                    PolicyActionKind.ShowUnknownInterfacePrompt,
                    PolicyReasonCode.UnknownInterface);
            }

            Add(99, PolicyActionPhase.Notify, PolicyActionKind.PublishStatus);
        }
    }

    private static bool RequiresRecovery(
        ProtectionState previousState,
        RecoveryStatus recoveryStatus) =>
        recoveryStatus is RecoveryStatus.Required or
            RecoveryStatus.InProgress or
            RecoveryStatus.Failed ||
        previousState is not ProtectionState.Idle and
            not ProtectionState.Observing and
            not ProtectionState.Recovering;

    private static void AddReason(
        ICollection<PolicyReasonCode> reasons,
        PolicyReasonCode reason)
    {
        if (!reasons.Contains(reason))
        {
            reasons.Add(reason);
        }
    }
}
