namespace DuskFlowFence.Domain;

public sealed record PolicyReasonDescriptor(
    string StableCode,
    string UserMessage);

public static class PolicyReasonCatalog
{
    public static PolicyReasonDescriptor Get(PolicyReasonCode reason) => reason switch
    {
        PolicyReasonCode.NoActiveProtectionSession =>
            new("DFF-SESSION-001", "当前没有活动保护会话。"),
        PolicyReasonCode.CampusNotDetected =>
            new("DFF-NET-001", "未检测到校园出口，当前不干预网络。"),
        PolicyReasonCode.WaitingForV2rayN =>
            new("DFF-V2N-001", "正在等待 v2rayN 启动。"),
        PolicyReasonCode.WaitingForTun =>
            new("DFF-V2N-002", "正在等待 v2rayN TUN 模式。"),
        PolicyReasonCode.ArmingRequired =>
            new("DFF-POL-001", "正在建立防泄漏护栏并验证出口。"),
        PolicyReasonCode.SafetyComponentsNotVerified =>
            new("DFF-POL-002", "安全组件尚未完成验证，敏感流量保持阻断。"),
        PolicyReasonCode.ProtectedWithDualEgress =>
            new("DFF-POL-003", "双出口保护已生效。"),
        PolicyReasonCode.CampusPublicUnavailable =>
            new("DFF-HLT-001", "校园公网不可用，公网直连已改走手机出口。"),
        PolicyReasonCode.MobileUnavailable =>
            new("DFF-HLT-002", "手机出口不可用，敏感流量已阻断。"),
        PolicyReasonCode.MobileInterfaceChanged =>
            new("DFF-NET-002", "手机出口已切换，正在重新验证。"),
        PolicyReasonCode.MobileRecovered =>
            new("DFF-HLT-003", "手机出口已恢复，正在撤销校园临时授权并重新验证。"),
        PolicyReasonCode.CampusOverrideGranted =>
            new("DFF-AUTH-001", "已授权本次手机断联期间临时使用校园出口。"),
        PolicyReasonCode.CampusOverrideActive =>
            new("DFF-AUTH-002", "高风险：敏感流量正在临时使用校园出口。"),
        PolicyReasonCode.CampusOverrideRevoked =>
            new("DFF-AUTH-003", "本次校园临时授权已撤销。"),
        PolicyReasonCode.StaleOutageCommand =>
            new("DFF-AUTH-004", "该操作不属于当前手机断联，已拒绝。"),
        PolicyReasonCode.NodeUnhealthy =>
            new("DFF-HLT-004", "手机网络正常，但代理节点不可用。"),
        PolicyReasonCode.NodeHealthUnknown =>
            new("DFF-HLT-005", "代理节点状态尚未确认，代理流量保持阻断。"),
        PolicyReasonCode.UnknownInterface =>
            new("DFF-NET-003", "发现角色未知的活动出口，需要用户确认。"),
        PolicyReasonCode.ConflictingTunOrVpn =>
            new("DFF-NET-004", "发现其他 TUN 或 VPN，敏感流量保持阻断。"),
        PolicyReasonCode.UnsupportedV2rayNVersion =>
            new("DFF-V2N-003", "当前 v2rayN 版本尚未通过兼容验证。"),
        PolicyReasonCode.UnsupportedV2rayNTopology =>
            new("DFF-V2N-004", "当前 v2rayN 核心拓扑不受支持。"),
        PolicyReasonCode.UnknownV2rayNState =>
            new("DFF-V2N-005", "无法识别 v2rayN 状态，敏感流量保持阻断。"),
        PolicyReasonCode.ExplicitConflict =>
            new("DFF-CONFLICT-001", "检测到策略冲突，敏感流量保持阻断。"),
        PolicyReasonCode.RecoveryRequired =>
            new("DFF-REC-001", "需要恢复保护会话开始前的网络状态。"),
        PolicyReasonCode.RecoveryInProgress =>
            new("DFF-REC-002", "正在恢复保护会话开始前的网络状态。"),
        PolicyReasonCode.RecoveryFailed =>
            new("DFF-REC-003", "网络恢复未完成，需要立即处理。"),
        PolicyReasonCode.PromptRequired =>
            new("DFF-PROMPT-001", "敏感流量已阻断，等待用户处理。"),
        PolicyReasonCode.PromptSuppressedByCooldown =>
            new("DFF-PROMPT-002", "阻断已生效，重复提示正在冷却。"),
        PolicyReasonCode.PromptAlreadyHandled =>
            new("DFF-PROMPT-003", "本次手机断联提示已处理，继续保持当前选择。"),
        _ => throw new ArgumentOutOfRangeException(
            nameof(reason),
            reason,
            "Unknown policy reason code."),
    };
}
