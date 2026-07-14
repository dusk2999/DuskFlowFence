using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;

namespace DuskFlowFence.App.Core;

public enum ExitRestoreOutcomeKind
{
    Completed,
    UserCancelled,
    ServiceUnavailable,
    Rejected,
    TimedOut,
}

public sealed record ExitRestoreOutcome(
    ExitRestoreOutcomeKind Kind,
    string Message,
    string? ReasonCode = null)
{
    public bool IsCompleted => Kind == ExitRestoreOutcomeKind.Completed;
}

public sealed class ExitCoordinator
{
    private static readonly TimeSpan RestoreTimeout = TimeSpan.FromSeconds(60);
    private readonly IProtectionServiceClient _client;

    public ExitCoordinator(IProtectionServiceClient client)
    {
        _client = client ?? throw new ArgumentNullException(nameof(client));
    }

    public async ValueTask<ExitRestoreOutcome> ExitAndRestoreAsync(
        bool userConfirmed,
        CancellationToken cancellationToken = default)
    {
        if (!userConfirmed)
        {
            return new(
                ExitRestoreOutcomeKind.UserCancelled,
                "用户取消退出，保护会话保持不变。");
        }

        if (_client.ConnectionState != ServiceConnectionState.Connected)
        {
            return new(
                ExitRestoreOutcomeKind.ServiceUnavailable,
                "本机保护服务未连接，无法确认网络已经恢复；应用不会假装恢复完成。",
                "ipc.not-connected");
        }

        try
        {
            var result = await _client.SendCommandAsync(
                ClientCommandKind.ExitAndRestore,
                cancellationToken: cancellationToken).ConfigureAwait(false);
            if (result.Code != CommandResultCode.Accepted)
            {
                return new(
                    ExitRestoreOutcomeKind.Rejected,
                    $"服务拒绝退出恢复：{result.ReasonCode}",
                    result.ReasonCode);
            }

            await _client.WaitForStatusAsync(
                snapshot => IsRestoredState(snapshot),
                RestoreTimeout,
                cancellationToken).ConfigureAwait(false);
            return new(
                ExitRestoreOutcomeKind.Completed,
                "后台服务已签名确认网络恢复完成。");
        }
        catch (TimeoutException exception)
        {
            return new(
                ExitRestoreOutcomeKind.TimedOut,
                $"等待网络恢复超时：{exception.Message}",
                "recovery.timeout");
        }
        catch (ServiceUnavailableException exception)
        {
            return new(
                ExitRestoreOutcomeKind.ServiceUnavailable,
                $"恢复过程中服务连接中断：{exception.Message}",
                "ipc.disconnected-during-recovery");
        }
    }

    private static bool IsRestoredState(StatusSnapshot snapshot)
    {
        return (snapshot.State is ProtectionState.Idle or ProtectionState.Observing)
            && !snapshot.RecoveryRequired
            && string.IsNullOrWhiteSpace(snapshot.ConflictCode);
    }
}
