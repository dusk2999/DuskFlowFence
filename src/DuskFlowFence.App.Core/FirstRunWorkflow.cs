using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;

namespace DuskFlowFence.App.Core;

public enum WizardCheckState
{
    Unknown,
    Passed,
    Failed,
}

public sealed record WizardCheck(
    string Code,
    string DisplayName,
    WizardCheckState State,
    string Reason)
{
    public bool IsPassed => State == WizardCheckState.Passed;
}

public sealed record WizardServiceChecks(
    WizardCheck Service,
    WizardCheck V2rayN,
    WizardCheck TunAndCore,
    WizardCheck CampusInterface,
    WizardCheck MobileInterface,
    WizardCheck CampusProbe,
    WizardCheck UnknownInterfaces,
    WizardCheck SettingsValidation,
    WizardCheck Ipv4LeakTest,
    WizardCheck UdpLeakTest,
    WizardCheck DnsLeakTest,
    WizardCheck Ipv6LeakTest,
    WizardCheck RestoreTest)
{
    public IReadOnlyList<WizardCheck> All =>
    [
        Service,
        V2rayN,
        TunAndCore,
        CampusInterface,
        MobileInterface,
        CampusProbe,
        UnknownInterfaces,
        SettingsValidation,
        Ipv4LeakTest,
        UdpLeakTest,
        DnsLeakTest,
        Ipv6LeakTest,
        RestoreTest,
    ];

    public static WizardServiceChecks Unknown { get; } = new(
        UnknownCheck("wizard.service", "后台服务"),
        UnknownCheck("wizard.v2rayn", "v2rayN"),
        UnknownCheck("wizard.tun-core", "TUN 与核心"),
        UnknownCheck("wizard.campus-interface", "校园出口"),
        UnknownCheck("wizard.mobile-interface", "手机出口"),
        UnknownCheck("wizard.campus-probe", "校园检测地址"),
        UnknownCheck("wizard.unknown-interfaces", "未知接口确认"),
        UnknownCheck("wizard.settings", "后台设置校验"),
        UnknownCheck("wizard.leak.ipv4", "IPv4 出口自检"),
        UnknownCheck("wizard.leak.udp", "UDP 出口自检"),
        UnknownCheck("wizard.leak.dns", "DNS 出口自检"),
        UnknownCheck("wizard.leak.ipv6", "IPv6 出口自检"),
        UnknownCheck("wizard.restore", "恢复能力自检"));

    public static WizardServiceChecks FromVerifiedStatus(StatusSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var campus = snapshot.Interfaces.Any(item =>
            item.Role == InterfaceRole.Campus && item.IsSelected);
        var mobile = snapshot.Interfaces.Any(item =>
            item.Role == InterfaceRole.MobileCandidate && item.IsSelected);
        return new WizardServiceChecks(
            Passed("wizard.service", "后台服务", "签名状态已验证"),
            Check(
                "wizard.v2rayn",
                "v2rayN",
                !string.IsNullOrWhiteSpace(snapshot.V2rayNPath)
                    && !string.IsNullOrWhiteSpace(snapshot.V2rayNVersion)
                    && snapshot.V2rayNStatus is not V2rayNRuntimeStatus.NotRunning
                        and not V2rayNRuntimeStatus.UnsupportedVersion
                        and not V2rayNRuntimeStatus.Unknown,
                $"服务报告 {snapshot.V2rayNStatus}"),
            Check(
                "wizard.tun-core",
                "TUN 与核心",
                snapshot.TunEnabled == true
                    && snapshot.V2rayNStatus == V2rayNRuntimeStatus.Ready
                    && !string.IsNullOrWhiteSpace(snapshot.V2rayNCoreKind),
                snapshot.TunEnabled == true
                    ? $"核心 {snapshot.V2rayNCoreKind ?? "未知"}"
                    : "TUN 未就绪"),
            Check(
                "wizard.campus-interface",
                "校园出口",
                campus,
                campus ? "已由服务选中" : "服务未选中校园出口"),
            Check(
                "wizard.mobile-interface",
                "手机出口",
                mobile && snapshot.MobilePublicHealth == HealthStatus.Healthy,
                mobile
                    ? $"公网健康：{snapshot.MobilePublicHealth}"
                    : "服务未选中手机出口"),
            Check(
                "wizard.campus-probe",
                "校园检测地址",
                snapshot.CampusInternalHealth == HealthStatus.Healthy,
                $"校园内网健康：{snapshot.CampusInternalHealth}"),
            Check(
                "wizard.unknown-interfaces",
                "未知接口确认",
                !snapshot.Interfaces.Any(item =>
                    item.Role == InterfaceRole.Unknown
                    && item.LinkHealth == HealthStatus.Healthy),
                snapshot.Interfaces.Any(item =>
                    item.Role == InterfaceRole.Unknown
                    && item.LinkHealth == HealthStatus.Healthy)
                    ? "仍有活动未知接口需要确认"
                    : "没有未确认的活动接口"),
            Check(
                "wizard.settings",
                "后台设置校验",
                snapshot.SettingsValidationCodes.IsDefaultOrEmpty,
                snapshot.SettingsValidationCodes.IsDefaultOrEmpty
                    ? "后台校验通过"
                    : string.Join("、", snapshot.SettingsValidationCodes)),
            LeakCheck(snapshot.LeakSelfTest, LeakSelfTestCheckKind.ProxyTcp,
                "wizard.leak.ipv4", "IPv4 出口自检"),
            LeakCheck(snapshot.LeakSelfTest, LeakSelfTestCheckKind.ProxyUdp,
                "wizard.leak.udp", "UDP 出口自检"),
            LeakCheck(snapshot.LeakSelfTest, LeakSelfTestCheckKind.ExternalDns,
                "wizard.leak.dns", "DNS 出口自检"),
            LeakCheck(snapshot.LeakSelfTest, LeakSelfTestCheckKind.Ipv6,
                "wizard.leak.ipv6", "IPv6 出口自检"),
            LeakCheck(snapshot.LeakSelfTest, LeakSelfTestCheckKind.Recovery,
                "wizard.restore", "恢复能力自检"));
    }

    private static WizardCheck UnknownCheck(string code, string displayName) =>
        new(code, displayName, WizardCheckState.Unknown, "等待后台服务签名结果");

    private static WizardCheck Passed(
        string code,
        string displayName,
        string reason) => new(code, displayName, WizardCheckState.Passed, reason);

    private static WizardCheck Check(
        string code,
        string displayName,
        bool passed,
        string reason) => new(
            code,
            displayName,
            passed ? WizardCheckState.Passed : WizardCheckState.Failed,
            reason);

    private static WizardCheck LeakCheck(
        LeakSelfTestStatus status,
        LeakSelfTestCheckKind kind,
        string code,
        string displayName)
    {
        var check = status.Checks.FirstOrDefault(item => item.Kind == kind);
        if (check is null)
        {
            return UnknownCheck(code, displayName);
        }

        return new WizardCheck(
            code,
            displayName,
            check.State switch
            {
                LeakSelfTestState.Passed => WizardCheckState.Passed,
                LeakSelfTestState.Failed or LeakSelfTestState.Unavailable =>
                    WizardCheckState.Failed,
                _ => WizardCheckState.Unknown,
            },
            string.IsNullOrWhiteSpace(check.ReasonCode)
                ? check.State.ToString()
                : check.ReasonCode);
    }
}

public sealed record WizardReadiness(
    bool CanComplete,
    IReadOnlyList<string> BlockingCodes,
    IReadOnlyList<SettingsValidationIssue> SettingsIssues);

public static class FirstRunReadinessEvaluator
{
    public static WizardReadiness Evaluate(
        DuskFlowFenceSettings settings,
        WizardServiceChecks checks)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(checks);
        var settingsValidation = SettingsValidator.Validate(
            settings with { FirstRunCompleted = false },
            requireProtectionReady: true);
        var blocking = checks.All
            .Where(check => !check.IsPassed)
            .Select(check => check.Code)
            .Concat(settingsValidation.Issues
                .Where(issue => issue.Severity == SettingsValidationSeverity.Error)
                .Select(issue => issue.Code))
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        return new WizardReadiness(
            blocking.Length == 0,
            blocking,
            settingsValidation.Issues);
    }
}

public sealed class FirstRunWorkflow
{
    private readonly SettingsWorkflow _settingsWorkflow;

    public FirstRunWorkflow(SettingsWorkflow settingsWorkflow)
    {
        _settingsWorkflow = settingsWorkflow
            ?? throw new ArgumentNullException(nameof(settingsWorkflow));
    }

    public async ValueTask<SettingsSaveResult> SaveDraftAsync(
        DuskFlowFenceSettings settings,
        CancellationToken cancellationToken = default)
    {
        return await _settingsWorkflow.ValidateAndSaveAsync(
            settings with { FirstRunCompleted = false },
            requireProtectionReady: false,
            cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask<SettingsSaveResult> CompleteAsync(
        DuskFlowFenceSettings settings,
        WizardServiceChecks checks,
        CancellationToken cancellationToken = default)
    {
        var readiness = FirstRunReadinessEvaluator.Evaluate(settings, checks);
        if (!readiness.CanComplete)
        {
            var issues = readiness.SettingsIssues.ToList();
            issues.AddRange(readiness.BlockingCodes
                .Where(code => issues.All(issue => issue.Code != code))
                .Select(code => new SettingsValidationIssue(
                    code,
                    "ServiceChecks",
                    SettingsValidationSeverity.Error)));
            return new SettingsSaveResult(false, issues.AsReadOnly());
        }

        return await _settingsWorkflow.ValidateAndSaveAsync(
            settings with { FirstRunCompleted = true },
            requireProtectionReady: true,
            cancellationToken).ConfigureAwait(false);
    }
}
