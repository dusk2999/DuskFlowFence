namespace DuskFlowFence.Network.Abstractions.Wfp;

public static class WfpRuleWeights
{
    public const ulong ApplicationInterfaceBlock = 200;
    public const ulong GlobalSensitiveBlock = 300;
    // Higher than the core's default deny (200), but lower than every global
    // DNS/IPv6 sensitive block so an egress permit cannot bypass those guards.
    public const ulong VerifiedCoreEgressPermit = 250;
    public const ulong CampusInternalPrefixPermit = 500;
    public const ulong CampusDnsPermit = 600;
    public const ulong ApplicationSensitiveBlock = 650;
    public const ulong LinkLocalAndControlPermit = 700;

    public static bool IsDefined(ulong value) => value is
        ApplicationInterfaceBlock or
        GlobalSensitiveBlock or
        VerifiedCoreEgressPermit or
        CampusInternalPrefixPermit or
        CampusDnsPermit or
        ApplicationSensitiveBlock or
        LinkLocalAndControlPermit;
}

public abstract record WfpCondition;

public sealed record WfpApplicationCondition(WfpApplicationPath Application) : WfpCondition;

public sealed record WfpInterfaceCondition(WfpInterfaceLuid InterfaceLuid) : WfpCondition;

public sealed record WfpNextHopInterfaceCondition(WfpInterfaceLuid InterfaceLuid) : WfpCondition;

public sealed record WfpLocalAddressCondition(WfpIpPrefix Prefix) : WfpCondition;

public sealed record WfpRemoteAddressCondition(WfpIpPrefix Prefix) : WfpCondition;

public sealed record WfpRemotePortCondition(ushort Port) : WfpCondition;

public sealed record WfpProtocolCondition(WfpIpProtocol Protocol) : WfpCondition;

public sealed class WfpCompiledRule
{
    public WfpCompiledRule(
        Guid key,
        string name,
        WfpGuardGroup group,
        WfpAddressFamily addressFamily,
        WfpFilterAction action,
        ulong weight,
        IEnumerable<WfpCondition> conditions)
    {
        if (key == Guid.Empty)
        {
            throw new ArgumentException("A WFP filter key cannot be empty.", nameof(key));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(conditions);

        var conditionArray = conditions.ToArray();
        if (conditionArray.Any(static condition => condition is null))
        {
            throw new ArgumentException("A WFP rule cannot contain null conditions.", nameof(conditions));
        }

        if (!Enum.IsDefined(group) ||
            !Enum.IsDefined(addressFamily) ||
            !Enum.IsDefined(action) ||
            !WfpRuleWeights.IsDefined(weight))
        {
            throw new ArgumentException("The WFP rule contains an unknown enum or weight value.");
        }

        var addressConditions = conditionArray.OfType<WfpRemoteAddressCondition>().ToArray();
        if (addressConditions.Any(condition => condition.Prefix.AddressFamily != addressFamily))
        {
            throw new ArgumentException(
                "A remote address condition must match the rule address family.",
                nameof(conditions));
        }

        var localAddressConditions = conditionArray.OfType<WfpLocalAddressCondition>().ToArray();
        if (localAddressConditions.Any(condition =>
                condition.Prefix.AddressFamily != addressFamily ||
                !condition.Prefix.IsExactAddress))
        {
            throw new ArgumentException(
                "A local address condition must be an exact address matching the rule address family.",
                nameof(conditions));
        }

        var protocolConditions = conditionArray.OfType<WfpProtocolCondition>().ToArray();
        if (protocolConditions.Any(condition =>
                condition.Protocol == WfpIpProtocol.IcmpV6 &&
                addressFamily != WfpAddressFamily.IPv6))
        {
            throw new ArgumentException("ICMPv6 can only be used on an IPv6 rule.", nameof(conditions));
        }

        if (conditionArray.OfType<WfpRemotePortCondition>().Any(static condition => condition.Port == 0))
        {
            throw new ArgumentException("Remote port zero is not a valid endpoint constraint.", nameof(conditions));
        }

        Key = key;
        Name = name;
        Group = group;
        AddressFamily = addressFamily;
        Action = action;
        Weight = weight;
        Conditions = Array.AsReadOnly(conditionArray);
    }

    public Guid Key { get; }

    public string Name { get; }

    public WfpGuardGroup Group { get; }

    public WfpAddressFamily AddressFamily { get; }

    public WfpFilterAction Action { get; }

    public ulong Weight { get; }

    public IReadOnlyList<WfpCondition> Conditions { get; }
}

public sealed class WfpCompiledRuleSet
{
    public WfpCompiledRuleSet(long generation, IEnumerable<WfpCompiledRule> rules)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(generation);

        ArgumentNullException.ThrowIfNull(rules);
        var ruleArray = rules.ToArray();
        if (ruleArray.Any(static rule => rule is null))
        {
            throw new ArgumentException("A WFP rule set cannot contain null rules.", nameof(rules));
        }

        if (ruleArray.Select(static rule => rule.Key).Distinct().Count() != ruleArray.Length)
        {
            throw new ArgumentException("Every WFP rule key must be unique.", nameof(rules));
        }

        Generation = generation;
        Rules = Array.AsReadOnly(ruleArray);
    }

    public long Generation { get; }

    public IReadOnlyList<WfpCompiledRule> Rules { get; }

    public static WfpCompiledRuleSet Empty(long generation) => new(generation, []);
}

public sealed class WfpTransactionCommitGuard
{
    private readonly Func<bool> _isCommitAllowed;

    public WfpTransactionCommitGuard(
        Func<bool> isCommitAllowed,
        string rejectionReason)
    {
        ArgumentNullException.ThrowIfNull(isCommitAllowed);
        ArgumentException.ThrowIfNullOrWhiteSpace(rejectionReason);
        _isCommitAllowed = isCommitAllowed;
        RejectionReason = rejectionReason;
    }

    public string RejectionReason { get; }

    public bool IsCommitAllowed => _isCommitAllowed();

    public void ThrowIfCommitRejected()
    {
        if (!IsCommitAllowed)
        {
            throw new WfpTransactionCommitRejectedException(RejectionReason);
        }
    }
}

public sealed class WfpTransactionCommitRejectedException : Exception
{
    public WfpTransactionCommitRejectedException(string reason)
        : base($"The WFP transaction commit was rejected: {reason}")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        Reason = reason;
    }

    public string Reason { get; }
}

public interface IWfpPolicySession : IDisposable
{
    long? ActiveGeneration { get; }

    IReadOnlyList<ulong> ActiveFilterIds { get; }

    void ReplaceRuleSet(
        WfpCompiledRuleSet ruleSet,
        WfpTransactionCommitGuard? commitGuard = null);
}
