using System.Collections.Immutable;

namespace DuskFlowFence.Domain;

public enum V2rayNRuntimeStatus
{
    NotRunning,
    TunDisabled,
    Ready,
    ConfigurationChanging,
    UnsupportedVersion,
    UnsupportedTopology,
    Unknown,
}

public enum ProxyNodeHealth
{
    Unknown,
    Healthy,
    Unhealthy,
}

public enum RecoveryStatus
{
    NotRequired,
    Required,
    InProgress,
    Completed,
    Failed,
}

public enum ConflictKind
{
    ConfigurationDrift,
    UnsupportedDnsConfiguration,
    UnsupportedIpv6Path,
    ExternalPolicyWriter,
    RecoveryFailure,
    Other,
}

public sealed record PolicyConflict(
    ConflictKind Kind,
    string Code);

public sealed record ProtectionFacts(
    long Generation,
    DateTimeOffset ObservedAt,
    bool ProtectionSessionRequested,
    RecoveryStatus RecoveryStatus,
    bool SafetyComponentsVerified,
    bool RequiresArming,
    V2rayNRuntimeStatus V2rayNStatus,
    ProxyNodeHealth NodeHealth,
    NetworkFactsSnapshot Network,
    ImmutableArray<PolicyConflict> Conflicts,
    string RuntimeFingerprint = "",
    long RuntimeReconfigurationEpoch = 0);

public sealed class PolicySettings
{
    public PolicySettings(
        InterfaceClassifierOptions classifierOptions,
        TimeSpan PromptCooldown)
    {
        ArgumentNullException.ThrowIfNull(classifierOptions);

        if (PromptCooldown < TimeSpan.FromSeconds(5) ||
            PromptCooldown > TimeSpan.FromSeconds(10))
        {
            throw new ArgumentOutOfRangeException(
                nameof(PromptCooldown),
                PromptCooldown,
                "Prompt cooldown must be between five and ten seconds.");
        }

        ClassifierOptions = classifierOptions;
        this.PromptCooldown = PromptCooldown;
    }

    public static PolicySettings Default { get; } = new(
        InterfaceClassifierOptions.Default,
        TimeSpan.FromSeconds(8));

    public InterfaceClassifierOptions ClassifierOptions { get; }

    public TimeSpan PromptCooldown { get; }
}

public enum PolicyCommandKind
{
    None,
    AuthorizeCampusForCurrentOutage,
    ContinueBlocking,
    DismissPrompt,
    ReopenBlockedStatePrompt,
    RevokeCampusOverride,
}

public sealed record PolicyCommand(
    PolicyCommandKind Kind,
    OutageId? OutageId)
{
    public static PolicyCommand None { get; } = new(PolicyCommandKind.None, null);

    public static PolicyCommand ForOutage(
        PolicyCommandKind kind,
        OutageId outageId) =>
        new(kind, outageId);
}

public sealed record PolicyEvaluationRequest(
    ProtectionFacts Facts,
    PolicyContext PreviousContext,
    PolicySettings Settings,
    PolicyCommand Command);
