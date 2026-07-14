using System.ComponentModel;
using System.Globalization;
using System.Runtime.CompilerServices;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;

namespace DuskFlowFence.App.Core;

public sealed record InterfacePresentation(
    string Name,
    string Role,
    string LinkHealth,
    string CampusHealth,
    string PublicHealth,
    bool IsSelected,
    bool IsRemembered);

public sealed record StatusPresentation
{
    public required bool IsServiceAvailable { get; init; }

    public required string ServiceSummary { get; init; }

    public required string OverallState { get; init; }

    public required string StateDetail { get; init; }

    public required string CampusInterface { get; init; }

    public required string CampusInternalHealth { get; init; }

    public required string CampusPublicHealth { get; init; }

    public required string MobileInterface { get; init; }

    public required string MobilePublicHealth { get; init; }

    public required string OtherMobileCandidates { get; init; }

    public required string V2rayNPath { get; init; }

    public required string V2rayNVersion { get; init; }

    public required string TunStatus { get; init; }

    public required string CoreKind { get; init; }

    public required string ActiveNode { get; init; }

    public required string NodeHealth { get; init; }

    public required string DnsMode { get; init; }

    public required string Ipv6Egress { get; init; }

    public required string LastReason { get; init; }

    public required string LastChangedAt { get; init; }

    public required string Conflict { get; init; }

    public required string Authorization { get; init; }

    public required IReadOnlyList<InterfacePresentation> Interfaces { get; init; }

    public required bool CanHandleBlockedState { get; init; }

    public required bool CanRevokeAuthorization { get; init; }

    public required bool IsHighRisk { get; init; }

    public required long StatusSequence { get; init; }

    public static StatusPresentation Unavailable(string message) => new()
    {
        IsServiceAvailable = false,
        ServiceSummary = message,
        OverallState = "不可用",
        StateDetail = "未取得并验证后台服务签名状态，不能确认出口保护。",
        CampusInterface = "不可用",
        CampusInternalHealth = "不可用",
        CampusPublicHealth = "不可用",
        MobileInterface = "不可用",
        MobilePublicHealth = "不可用",
        OtherMobileCandidates = "不可用",
        V2rayNPath = "不可用",
        V2rayNVersion = "不可用",
        TunStatus = "不可用",
        CoreKind = "不可用",
        ActiveNode = "不可用",
        NodeHealth = "不可用",
        DnsMode = "不可用",
        Ipv6Egress = "不可用",
        LastReason = "不可用",
        LastChangedAt = "不可用",
        Conflict = "不可用",
        Authorization = "不可用",
        Interfaces = [],
        CanHandleBlockedState = false,
        CanRevokeAuthorization = false,
        IsHighRisk = true,
        StatusSequence = 0,
    };
}

public static class StatusPresenter
{
    public static StatusPresentation FromVerifiedSnapshot(StatusSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var campus = snapshot.Interfaces
            .Where(item => item.Role == InterfaceRole.Campus)
            .OrderByDescending(item => item.IsSelected)
            .ThenBy(item => item.FriendlyName, StringComparer.CurrentCultureIgnoreCase)
            .ToArray();
        var mobile = snapshot.Interfaces
            .Where(item => item.Role == InterfaceRole.MobileCandidate)
            .OrderByDescending(item => item.IsSelected)
            .ThenBy(item => item.FriendlyName, StringComparer.CurrentCultureIgnoreCase)
            .ToArray();
        var selectedCampus = campus.FirstOrDefault(item => item.IsSelected)
            ?? campus.FirstOrDefault();
        var selectedMobile = mobile.FirstOrDefault(item => item.IsSelected);
        var candidates = mobile.Where(item => !item.IsSelected).ToArray();
        var reason = PolicyReasonCatalog.Get(snapshot.PrimaryReason);
        var conflict = string.IsNullOrWhiteSpace(snapshot.ConflictCode)
            ? snapshot.RecoveryRequired
                ? "需要恢复网络配置"
                : "无"
            : snapshot.ConflictCode;

        return new StatusPresentation
        {
            IsServiceAvailable = true,
            ServiceSummary = $"已验证服务状态 · 序列 {snapshot.Sequence}",
            OverallState = LocalizeState(snapshot.State),
            StateDetail = reason.UserMessage,
            CampusInterface = FormatInterface(selectedCampus),
            CampusInternalHealth = LocalizeHealth(snapshot.CampusInternalHealth),
            CampusPublicHealth = LocalizeHealth(snapshot.CampusPublicHealth),
            MobileInterface = FormatInterface(selectedMobile),
            MobilePublicHealth = LocalizeHealth(snapshot.MobilePublicHealth),
            OtherMobileCandidates = candidates.Length == 0
                ? "无"
                : string.Join("、", candidates.Select(item => item.FriendlyName)),
            V2rayNPath = EmptyAsUnavailable(snapshot.V2rayNPath),
            V2rayNVersion = EmptyAsUnavailable(snapshot.V2rayNVersion),
            TunStatus = snapshot.TunEnabled switch
            {
                true => $"已启用 · {LocalizeV2rayN(snapshot.V2rayNStatus)}",
                false => $"未启用 · {LocalizeV2rayN(snapshot.V2rayNStatus)}",
                null => $"未知 · {LocalizeV2rayN(snapshot.V2rayNStatus)}",
            },
            CoreKind = EmptyAsUnavailable(snapshot.V2rayNCoreKind),
            ActiveNode = EmptyAsUnavailable(snapshot.ActiveNodeDisplayId),
            NodeHealth = LocalizeNodeHealth(snapshot.NodeHealth),
            DnsMode = EmptyAsUnknown(snapshot.DnsMode),
            Ipv6Egress = EmptyAsUnknown(snapshot.Ipv6Egress),
            LastReason = $"{reason.StableCode} · {reason.UserMessage}",
            LastChangedAt = snapshot.CreatedAt.ToLocalTime().ToString(
                "yyyy-MM-dd HH:mm:ss",
                CultureInfo.CurrentCulture),
            Conflict = conflict,
            Authorization = snapshot.ActiveOutageId is null
                ? "无本次断联授权"
                : snapshot.State == ProtectionState.CampusOverride
                    ? $"高风险：{snapshot.ActiveOutageId} 正在使用校园临时出口"
                    : $"{snapshot.ActiveOutageId}：敏感流量保持阻断",
            Interfaces = snapshot.Interfaces.Select(ToInterfacePresentation).ToArray(),
            CanHandleBlockedState = snapshot.State == ProtectionState.MobileLostBlocked
                && snapshot.ActiveOutageId is not null,
            CanRevokeAuthorization = snapshot.State == ProtectionState.CampusOverride
                && snapshot.ActiveOutageId is not null,
            IsHighRisk = snapshot.IsHighRisk,
            StatusSequence = snapshot.Sequence,
        };
    }

    public static string LocalizeState(ProtectionState state) => state switch
    {
        ProtectionState.Idle => "未启用",
        ProtectionState.Observing => "观察中",
        ProtectionState.Arming => "准备中",
        ProtectionState.Protected => "已保护",
        ProtectionState.CampusPublicDegraded => "校园公网异常",
        ProtectionState.MobileLostBlocked => "已阻断",
        ProtectionState.CampusOverride => "临时授权",
        ProtectionState.NodeFaultBlocked => "节点故障，已阻断",
        ProtectionState.ConflictBlocked => "冲突，已阻断",
        ProtectionState.Recovering => "正在恢复",
        _ => "未知",
    };

    public static string LocalizeHealth(HealthStatus status) => status switch
    {
        HealthStatus.Healthy => "正常",
        HealthStatus.Unhealthy => "异常",
        HealthStatus.Unknown => "未知",
        _ => "未知",
    };

    private static InterfacePresentation ToInterfacePresentation(
        InterfaceStatus status) => new(
            status.FriendlyName,
            LocalizeRole(status.Role),
            LocalizeHealth(status.LinkHealth),
            LocalizeHealth(status.CampusPresence),
            LocalizeHealth(status.PublicHealth),
            status.IsSelected,
            status.IsRemembered);

    private static string FormatInterface(InterfaceStatus? status)
    {
        return status is null
            ? "未检测到"
            : status.IsSelected
                ? $"{status.FriendlyName}（已选中）"
                : status.FriendlyName;
    }

    private static string LocalizeRole(InterfaceRole role) => role switch
    {
        InterfaceRole.Campus => "校园",
        InterfaceRole.MobileCandidate => "手机候选",
        InterfaceRole.Unknown => "未知",
        InterfaceRole.Ignored => "已忽略",
        InterfaceRole.Ineligible => "不参与",
        _ => "未知",
    };

    private static string LocalizeV2rayN(V2rayNRuntimeStatus status) => status switch
    {
        V2rayNRuntimeStatus.Ready => "TUN 已就绪",
        V2rayNRuntimeStatus.NotRunning => "v2rayN 未运行",
        V2rayNRuntimeStatus.TunDisabled => "TUN 未启用",
        V2rayNRuntimeStatus.ConfigurationChanging => "配置切换中",
        V2rayNRuntimeStatus.UnsupportedVersion => "版本不受支持",
        V2rayNRuntimeStatus.UnsupportedTopology => "核心拓扑不受支持",
        V2rayNRuntimeStatus.Unknown => "未知",
        _ => "未知",
    };

    private static string LocalizeNodeHealth(ProxyNodeHealth health) => health switch
    {
        ProxyNodeHealth.Healthy => "正常",
        ProxyNodeHealth.Unhealthy => "故障（继续阻断，不使用校园兜底）",
        ProxyNodeHealth.Unknown => "未知（继续阻断）",
        _ => "未知",
    };

    private static string EmptyAsUnknown(string? value) =>
        string.IsNullOrWhiteSpace(value) ? "未知" : value;

    private static string EmptyAsUnavailable(string? value) =>
        string.IsNullOrWhiteSpace(value) ? "不可用（服务未提供）" : value;
}

public sealed class MainStatusViewModel : INotifyPropertyChanged
{
    private StatusPresentation _current = StatusPresentation.Unavailable(
        "本机保护服务未连接。");

    public event PropertyChangedEventHandler? PropertyChanged;

    public StatusPresentation Current
    {
        get => _current;
        private set
        {
            if (ReferenceEquals(_current, value))
            {
                return;
            }

            _current = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(IsServiceAvailable));
            OnPropertyChanged(nameof(IsHighRisk));
        }
    }

    public bool IsServiceAvailable => Current.IsServiceAvailable;

    public bool IsHighRisk => Current.IsHighRisk;

    public void ApplyConnection(ServiceConnectionChanged connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (connection.State != ServiceConnectionState.Connected)
        {
            Current = StatusPresentation.Unavailable(connection.UserMessage);
        }
    }

    public void ApplyVerifiedStatus(StatusSnapshot snapshot)
    {
        Current = StatusPresenter.FromVerifiedSnapshot(snapshot);
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }
}
