using DuskFlowFence.Domain;
using DuskFlowFence.Update;

namespace DuskFlowFence.App.Core;

public interface IUpdatePackageDownloader
{
    ValueTask<string> DownloadAsync(
        UpdateRelease release,
        CancellationToken cancellationToken = default);
}

public sealed record UpdatePreparationResult(
    bool ReadyToInstall,
    string Message,
    string? PackagePath = null);

public sealed class UpdateWorkflow
{
    private readonly IProtectionServiceClient _serviceClient;
    private readonly ExitCoordinator _exitCoordinator;
    private readonly IUpdatePackageDownloader _downloader;

    public UpdateWorkflow(
        IProtectionServiceClient serviceClient,
        ExitCoordinator exitCoordinator,
        IUpdatePackageDownloader downloader)
    {
        _serviceClient = serviceClient
            ?? throw new ArgumentNullException(nameof(serviceClient));
        _exitCoordinator = exitCoordinator
            ?? throw new ArgumentNullException(nameof(exitCoordinator));
        _downloader = downloader ?? throw new ArgumentNullException(nameof(downloader));
    }

    public async ValueTask<UpdatePreparationResult> PrepareAsync(
        UpdateRelease release,
        bool userConfirmed,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(release);
        if (!userConfirmed)
        {
            return new(false, "更新未获用户主动确认，不会下载或安装。");
        }

        var status = _serviceClient.LastVerifiedStatus;
        if (_serviceClient.ConnectionState != ServiceConnectionState.Connected
            || status is null)
        {
            return new(false, "无法验证当前保护状态，已停止更新准备。");
        }

        if (RequiresRecoveryBeforeUpdate(status.State))
        {
            var recovery = await _exitCoordinator.ExitAndRestoreAsync(
                userConfirmed: true,
                cancellationToken).ConfigureAwait(false);
            if (!recovery.IsCompleted)
            {
                return new(false, $"网络恢复未确认完成：{recovery.Message}");
            }
        }

        var packagePath = await _downloader.DownloadAsync(
            release,
            cancellationToken).ConfigureAwait(false);
        return new(true, "更新包已验证，等待用户启动安装。", packagePath);
    }

    private static bool RequiresRecoveryBeforeUpdate(ProtectionState state) => state is not
        (ProtectionState.Idle or ProtectionState.Observing);
}
