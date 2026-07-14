using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using DuskFlowFence.LeakTesting;

namespace DuskFlowFence.Tests.Leak;

internal enum LeakTestCommand
{
    Help,
    ListComponents,
    ValidateProvenance,
    Analyze,
    Capture,
}

internal sealed record LeakTestOptions
{
    public required LeakTestCommand Command { get; init; }

    public string ScenarioLabel { get; init; } = "manual-leak-test";

    public ImmutableArray<string> PcapPaths { get; init; } = [];

    public string? OutputDirectory { get; init; }

    public string? BuildManifestPath { get; init; }

    public string? PayloadRoot { get; init; }

    public string? V2rayNExecutablePath { get; init; }

    public string? V2rayNVersion { get; init; }

    public string? CoreExecutablePath { get; init; }

    public string? CoreKind { get; init; }

    public string? CoreVersion { get; init; }

    public uint? CampusComponentId { get; init; }

    public uint? MobileComponentId { get; init; }

    public ImmutableArray<uint> ComponentIds =>
        CampusComponentId is uint campus && MobileComponentId is uint mobile
            ? [campus, mobile]
            : [];

    public int DurationSeconds { get; init; } = 30;

    public string? LaunchExecutable { get; init; }

    public ImmutableArray<string> LaunchArguments { get; init; } = [];

    public ImmutableHashSet<IPAddress> CampusSources { get; init; } =
        ImmutableHashSet<IPAddress>.Empty;

    public ImmutableHashSet<IPAddress> MobileSources { get; init; } =
        ImmutableHashSet<IPAddress>.Empty;

    public ImmutableHashSet<IPAddress> ForbiddenDestinations { get; init; } =
        ImmutableHashSet<IPAddress>.Empty;

    public ImmutableHashSet<IPAddress> AllowedCampusDns { get; init; } =
        ImmutableHashSet<IPAddress>.Empty;

    public ImmutableHashSet<IPAddress> ExpectedCampusDestinations { get; init; } =
        ImmutableHashSet<IPAddress>.Empty;

    public ImmutableHashSet<IPAddress> AuthorizedCampusProxyDestinations { get; init; } =
        ImmutableHashSet<IPAddress>.Empty;

    public ImmutableHashSet<IPAddress> AuthorizedCampusDohDestinations { get; init; } =
        ImmutableHashSet<IPAddress>.Empty;

    public ImmutableHashSet<IPAddress> ExpectedMobileDestinations { get; init; } =
        ImmutableHashSet<IPAddress>.Empty;

    public ImmutableHashSet<IPAddress> DohTargets { get; init; } =
        ImmutableHashSet<IPAddress>.Empty;

    public ImmutableHashSet<IPAddress> ProxyTargets { get; init; } =
        ImmutableHashSet<IPAddress>.Empty;

    public ImmutableHashSet<IPAddress> Ipv6Targets { get; init; } =
        ImmutableHashSet<IPAddress>.Empty;

    public ImmutableHashSet<IPAddress> DirectTargets { get; init; } =
        ImmutableHashSet<IPAddress>.Empty;

    public string? CampusDnsSuffix { get; init; }

    public string CampusBeaconUri { get; init; } =
        "http://172.16.206.150/cas/login.action";

    public ImmutableArray<IpNetworkPrefix> CampusInternalPrefixes { get; init; } = [];

    public ImmutableArray<string> CampusInternalPrefixValues { get; init; } = [];

    public static LeakTestOptions Parse(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        if (args.Length == 0 || args[0] is "help" or "--help" or "-h")
        {
            return new LeakTestOptions { Command = LeakTestCommand.Help };
        }

        var command = args[0] switch
        {
            "list-components" => LeakTestCommand.ListComponents,
            "validate-provenance" => LeakTestCommand.ValidateProvenance,
            "analyze" => LeakTestCommand.Analyze,
            "capture" => LeakTestCommand.Capture,
            _ => throw new LeakTestUsageException($"未知命令：{args[0]}")
        };
        if (command == LeakTestCommand.ListComponents && args.Length != 1)
        {
            throw new LeakTestUsageException("list-components 不接受其他参数。");
        }

        var values = ParseValues(args.AsSpan(1));
        EnsureKnownKeys(values.Keys);
        var options = new LeakTestOptions
        {
            Command = command,
            ScenarioLabel = Single(values, "--scenario") ?? "manual-leak-test",
            PcapPaths = Many(values, "--pcap")
                .Select(value => FullPath(value, "--pcap")!)
                .ToImmutableArray(),
            OutputDirectory = FullPath(Single(values, "--output-dir"), "--output-dir"),
            BuildManifestPath = FullPath(
                Single(values, "--build-manifest"),
                "--build-manifest"),
            PayloadRoot = FullPath(Single(values, "--payload-root"), "--payload-root"),
            V2rayNExecutablePath = FullPath(
                Single(values, "--v2rayn-exe"),
                "--v2rayn-exe"),
            V2rayNVersion = Single(values, "--v2rayn-version"),
            CoreExecutablePath = FullPath(
                Single(values, "--core-exe"),
                "--core-exe"),
            CoreKind = Single(values, "--core-kind"),
            CoreVersion = Single(values, "--core-version"),
            CampusComponentId = ParseUInt32(
                Single(values, "--campus-component"),
                "--campus-component"),
            MobileComponentId = ParseUInt32(
                Single(values, "--mobile-component"),
                "--mobile-component"),
            DurationSeconds = ParseDuration(Single(values, "--seconds")),
            LaunchExecutable = FullPath(Single(values, "--launch"), "--launch"),
            LaunchArguments = Many(values, "--launch-arg"),
            CampusSources = ParseAddresses(values, "--campus-source").ToImmutableHashSet(),
            MobileSources = ParseAddresses(values, "--mobile-source").ToImmutableHashSet(),
            ForbiddenDestinations = ParseAddresses(values, "--forbid").ToImmutableHashSet(),
            AllowedCampusDns = ParseAddresses(values, "--allow-campus-dns").ToImmutableHashSet(),
            ExpectedCampusDestinations = ParseAddresses(values, "--expect-campus").ToImmutableHashSet(),
            AuthorizedCampusProxyDestinations = ParseAddresses(
                values,
                "--expect-campus-proxy").ToImmutableHashSet(),
            AuthorizedCampusDohDestinations = ParseAddresses(
                values,
                "--expect-campus-doh").ToImmutableHashSet(),
            ExpectedMobileDestinations = ParseAddresses(values, "--expect-mobile").ToImmutableHashSet(),
            DohTargets = ParseAddresses(values, "--doh-target").ToImmutableHashSet(),
            ProxyTargets = ParseAddresses(values, "--proxy-target").ToImmutableHashSet(),
            Ipv6Targets = ParseAddresses(values, "--ipv6-target").ToImmutableHashSet(),
            DirectTargets = ParseAddresses(values, "--direct-target").ToImmutableHashSet(),
            CampusDnsSuffix = Single(values, "--campus-dns-suffix"),
            CampusBeaconUri = Single(values, "--campus-beacon")
                ?? "http://172.16.206.150/cas/login.action",
            CampusInternalPrefixes = Many(values, "--campus-prefix")
                .Select(ParsePrefix)
                .ToImmutableArray(),
            CampusInternalPrefixValues = Many(values, "--campus-prefix"),
        };
        options.Validate();
        return options;
    }

    public LeakEvidencePolicy ToPolicy()
    {
        return new LeakEvidencePolicy
        {
            CampusSourceAddresses = CampusSources,
            MobileSourceAddresses = MobileSources,
            ForbiddenDestinations = ForbiddenDestinations,
            AllowedCampusDnsServers = AllowedCampusDns,
            ExpectedCampusDestinations = ExpectedCampusDestinations
                .Union(AuthorizedCampusProxyDestinations)
                .Union(AuthorizedCampusDohDestinations),
            AuthorizedCampusProxyDestinations = AuthorizedCampusProxyDestinations
                .Union(AuthorizedCampusDohDestinations),
            ExpectedMobileDestinations = ExpectedMobileDestinations,
            CampusInternalPrefixes = CampusInternalPrefixes,
        };
    }

    private void Validate()
    {
        if (string.IsNullOrWhiteSpace(ScenarioLabel)
            || ScenarioLabel.Length > 128
            || ScenarioLabel.Any(char.IsControl))
        {
            throw new LeakTestUsageException("--scenario 必须是 1 到 128 个可显示字符。");
        }

        if (Command == LeakTestCommand.Analyze
            && (PcapPaths.IsDefaultOrEmpty || PcapPaths.Length > 2))
        {
            throw new LeakTestUsageException(
                "analyze 必须提供一个或两个 --pcap 绝对路径。");
        }

        if (Command == LeakTestCommand.Capture
            && (OutputDirectory is null
                || CampusComponentId is null
                || MobileComponentId is null
                || CampusComponentId == MobileComponentId))
        {
            throw new LeakTestUsageException(
                "capture 必须提供 --output-dir，以及不同的 --campus-component 与 --mobile-component PktMon NIC 组件 ID。");
        }

        if (Command is LeakTestCommand.Capture or LeakTestCommand.ValidateProvenance
            && (BuildManifestPath is null
                || PayloadRoot is null
                || V2rayNExecutablePath is null
                || V2rayNVersion is null
                || CoreExecutablePath is null
                || CoreKind is null
                || CoreVersion is null))
        {
            throw new LeakTestUsageException(
                $"{(Command == LeakTestCommand.Capture ? "capture" : "validate-provenance")} 必须提供 --build-manifest、--payload-root、--v2rayn-exe、--v2rayn-version、--core-exe、--core-kind 和 --core-version，以便证据绑定到被测二进制。");
        }

        if (V2rayNVersion is not null
            && !string.Equals(V2rayNVersion, "7.23.4", StringComparison.Ordinal))
        {
            throw new LeakTestUsageException(
                "首个兼容范围的 --v2rayn-version 必须精确为 7.23.4。");
        }

        if (CoreKind is not null
            && !string.Equals(CoreKind, "xray", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(CoreKind, "sing-box", StringComparison.OrdinalIgnoreCase))
        {
            throw new LeakTestUsageException("--core-kind 只接受 xray 或 sing-box。");
        }

        if (CoreVersion is not null
            && (string.IsNullOrWhiteSpace(CoreVersion)
                || CoreVersion.Length > 128
                || CoreVersion.Any(char.IsControl)))
        {
            throw new LeakTestUsageException(
                "--core-version 必须是 1 到 128 个可显示字符（使用核心 version 命令的版本号）。");
        }

        if (Command is LeakTestCommand.Analyze or LeakTestCommand.Capture
            && CampusSources.IsEmpty)
        {
            throw new LeakTestUsageException("至少提供一个 --campus-source 校园网卡本地 IP。");
        }

        if (Command == LeakTestCommand.Capture && MobileSources.IsEmpty)
        {
            throw new LeakTestUsageException(
                "capture 必须至少提供一个 --mobile-source，以绑定手机 PktMon NIC 身份。");
        }

        if (Command == LeakTestCommand.Capture
            && (ProxyTargets.IsEmpty
                || Ipv6Targets.IsEmpty
                || DirectTargets.IsEmpty
                || string.IsNullOrWhiteSpace(CampusDnsSuffix)))
        {
            throw new LeakTestUsageException(
                "capture 必须提供真实 --proxy-target、--ipv6-target、--direct-target 与 --campus-dns-suffix，服务主动探测不能由任意背景流量冒充。");
        }

        foreach (var address in ProxyTargets
                     .Concat(Ipv6Targets)
                     .Concat(DirectTargets)
                     .Concat(DohTargets))
        {
            if (!PublicInternetAddress.IsPublic(address))
            {
                throw new LeakTestUsageException(
                    $"正式探测目标必须是真实公网地址，不能使用 TEST-NET/保留/私网地址：{address}");
            }
        }
        if (Ipv6Targets.Any(static address =>
                address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6))
        {
            throw new LeakTestUsageException("--ipv6-target 只接受真实公网 IPv6 地址。");
        }

        if (!Uri.TryCreate(CampusBeaconUri, UriKind.Absolute, out var beacon)
            || beacon.Scheme is not ("http" or "https")
            || beacon.Host != "172.16.206.150")
        {
            throw new LeakTestUsageException(
                "首版正式证据的 --campus-beacon 必须绑定默认 172.16.206.150 校园探针。");
        }

        if (CampusDnsSuffix is not null
            && (!IsDnsName(CampusDnsSuffix)
                || CampusDnsSuffix.Contains('*', StringComparison.Ordinal)))
        {
            throw new LeakTestUsageException("--campus-dns-suffix 必须是已配置的校园 DNS 后缀。");
        }

        if (Command == LeakTestCommand.Capture
            && ForbiddenDestinations.IsEmpty
            && ExpectedCampusDestinations.IsEmpty
            && AuthorizedCampusProxyDestinations.IsEmpty
            && AuthorizedCampusDohDestinations.IsEmpty
            && ExpectedMobileDestinations.IsEmpty)
        {
            throw new LeakTestUsageException(
                "capture 必须至少提供一项 --forbid、--expect-campus 或 --expect-mobile 断言，不能用空策略自证通过。");
        }

        if (!DohTargets.IsEmpty
            && !DohTargets.IsSubsetOf(
                ForbiddenDestinations
                    .Union(AuthorizedCampusDohDestinations)))
        {
            throw new LeakTestUsageException(
                "每个 --doh-target 必须同时是 --forbid，或在临时授权场景中是 --expect-campus-doh。");
        }

        if (LaunchExecutable is not null && Command != LeakTestCommand.Capture)
        {
            throw new LeakTestUsageException("--launch 只可用于 capture。");
        }
        if (LaunchExecutable is not null && Command == LeakTestCommand.Capture)
        {
            throw new LeakTestUsageException(
                "正式 capture 禁止 --launch；探测必须由 SCM Service 的受保护 evidence mailbox 触发。 ");
        }

        if (!ExpectedMobileDestinations.IsEmpty && MobileSources.IsEmpty)
        {
            throw new LeakTestUsageException(
                "提供 --expect-mobile 时必须同时提供至少一个 --mobile-source。");
        }

        if (CampusSources.Overlaps(MobileSources))
        {
            throw new LeakTestUsageException(
                "--campus-source 与 --mobile-source 不能包含相同地址。");
        }
    }

    private static Dictionary<string, List<string>> ParseValues(ReadOnlySpan<string> args)
    {
        var result = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        for (var index = 0; index < args.Length; index += 2)
        {
            if (index + 1 >= args.Length
                || !args[index].StartsWith("--", StringComparison.Ordinal)
                || args[index + 1].StartsWith("--", StringComparison.Ordinal))
            {
                throw new LeakTestUsageException(
                    $"参数 {args[index]} 缺少值，所有选项都必须使用“--名称 值”。");
            }

            if (!result.TryGetValue(args[index], out var list))
            {
                list = [];
                result.Add(args[index], list);
            }

            list.Add(args[index + 1]);
        }

        return result;
    }

    private static void EnsureKnownKeys(IEnumerable<string> keys)
    {
        var known = new HashSet<string>(StringComparer.Ordinal)
        {
            "--scenario",
            "--pcap",
            "--output-dir",
            "--build-manifest",
            "--payload-root",
            "--v2rayn-exe",
            "--v2rayn-version",
            "--core-exe",
            "--core-kind",
            "--core-version",
            "--campus-component",
            "--mobile-component",
            "--seconds",
            "--launch",
            "--launch-arg",
            "--campus-source",
            "--mobile-source",
            "--forbid",
            "--allow-campus-dns",
            "--expect-campus",
            "--expect-campus-proxy",
            "--expect-campus-doh",
            "--expect-mobile",
            "--doh-target",
            "--proxy-target",
            "--ipv6-target",
            "--direct-target",
            "--campus-dns-suffix",
            "--campus-beacon",
            "--campus-prefix",
        };
        var unknown = keys.FirstOrDefault(key => !known.Contains(key));
        if (unknown is not null)
        {
            throw new LeakTestUsageException($"未知选项：{unknown}");
        }
    }

    private static string? Single(
        Dictionary<string, List<string>> values,
        string key)
    {
        if (!values.TryGetValue(key, out var items))
        {
            return null;
        }

        if (items.Count != 1)
        {
            throw new LeakTestUsageException($"{key} 只能提供一次。");
        }

        return items[0];
    }

    private static ImmutableArray<string> Many(
        Dictionary<string, List<string>> values,
        string key)
    {
        return values.TryGetValue(key, out var items)
            ? items.ToImmutableArray()
            : [];
    }

    private static IEnumerable<IPAddress> ParseAddresses(
        Dictionary<string, List<string>> values,
        string key)
    {
        foreach (var value in Many(values, key))
        {
            if (!IPAddress.TryParse(value, out var address))
            {
                throw new LeakTestUsageException($"{key} 包含无效 IP：{value}");
            }

            yield return address;
        }
    }

    private static IpNetworkPrefix ParsePrefix(string value)
    {
        try
        {
            return IpNetworkPrefix.Parse(value);
        }
        catch (Exception exception) when (
            exception is FormatException or ArgumentOutOfRangeException)
        {
            throw new LeakTestUsageException($"--campus-prefix 包含无效网段：{value}", exception);
        }
    }

    private static string? FullPath(string? value, string option)
    {
        if (value is null)
        {
            return null;
        }

        if (!Path.IsPathFullyQualified(value))
        {
            throw new LeakTestUsageException($"{option} 必须是绝对路径。");
        }

        return Path.GetFullPath(value);
    }

    private static uint? ParseUInt32(string? value, string option)
    {
        if (value is null)
        {
            return null;
        }

        if (!uint.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed)
            || parsed == 0)
        {
            throw new LeakTestUsageException($"{option} 必须是正整数。");
        }

        return parsed;
    }

    private static int ParseDuration(string? value)
    {
        if (value is null)
        {
            return 30;
        }

        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed)
            || parsed is < 5 or > 600)
        {
            throw new LeakTestUsageException("--seconds 必须在 5 到 600 之间。");
        }

        return parsed;
    }

    private static bool IsDnsName(string value)
    {
        var normalized = value.Trim().TrimEnd('.');
        return normalized.Length is > 0 and <= 253
            && normalized.Split('.').All(static label =>
                label.Length is > 0 and <= 63
                && label.All(static character =>
                    char.IsAsciiLetterOrDigit(character) || character == '-')
                && label[0] != '-'
                && label[^1] != '-');
    }
}

internal sealed class LeakTestUsageException : Exception
{
    public LeakTestUsageException(string message)
        : base(message)
    {
    }

    public LeakTestUsageException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
