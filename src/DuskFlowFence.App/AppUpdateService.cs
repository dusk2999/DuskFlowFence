using System.IO;
using System.Net.Http;
using DuskFlowFence.App.Core;
using DuskFlowFence.Update;

namespace DuskFlowFence.App;

internal enum AppUpdateCheckKind
{
    NotConfigured,
    Current,
    Available,
    Failed,
}

internal sealed record AppUpdateCheckResult(
    AppUpdateCheckKind Kind,
    string Message,
    UpdateRelease? Release = null);

internal sealed class AppUpdateService : IDisposable
{
    private readonly HttpClient _httpClient;
    private readonly AppUpdateConfiguration? _configuration;
    private readonly GitHubReleaseClient _releaseClient;
    private readonly UpdateWorkflow _workflow;
    private readonly UpdatePackageAuthenticodeVerifier _authenticodeVerifier;

    public AppUpdateService(
        IProtectionServiceClient serviceClient,
        ExitCoordinator exitCoordinator)
    {
        _httpClient = new HttpClient(new HttpClientHandler
        {
            AllowAutoRedirect = true,
            MaxAutomaticRedirections = 5,
            UseCookies = false,
        })
        {
            Timeout = TimeSpan.FromSeconds(30),
        };
        _configuration = AppUpdateConfiguration.TryRead(
            typeof(AppUpdateService).Assembly);
        _releaseClient = new GitHubReleaseClient(_httpClient);
        _authenticodeVerifier = new UpdatePackageAuthenticodeVerifier();
        var updateDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "DuskFlowFence",
            "Updates");
        _workflow = new UpdateWorkflow(
            serviceClient,
            exitCoordinator,
            new PackageDownloader(
                _httpClient,
                updateDirectory,
                _authenticodeVerifier,
                _configuration?.SignerSpkiSha256));
    }

    public async ValueTask<AppUpdateCheckResult> CheckAsync(
        CancellationToken cancellationToken = default)
    {
        if (_configuration is null)
        {
            return new(
                AppUpdateCheckKind.NotConfigured,
                "当前构建未启用经签名者锁定的正式更新源，未发起网络请求。");
        }

        try
        {
            var currentVersion = typeof(AppUpdateService).Assembly.GetName().Version
                ?? new Version(0, 0, 0);
            var result = await _releaseClient.CheckAsync(
                _configuration.Feed,
                currentVersion,
                cancellationToken).ConfigureAwait(false);
            return result.Availability == UpdateAvailability.Available
                ? new(
                    AppUpdateCheckKind.Available,
                    $"发现稳定版 {result.Release!.Version}。",
                    result.Release)
                : new(AppUpdateCheckKind.Current, "当前已是最新稳定版。");
        }
        catch (Exception exception) when (exception is HttpRequestException
            or TaskCanceledException
            or UpdateFeedException)
        {
            return new(AppUpdateCheckKind.Failed, $"更新检查失败：{exception.Message}");
        }
    }

    public async ValueTask<UpdatePreparationResult> PrepareAsync(
        UpdateRelease release,
        bool userConfirmed,
        CancellationToken cancellationToken = default)
    {
        if (_configuration is null)
        {
            return new UpdatePreparationResult(
                false,
                "当前构建未启用正式更新，未下载任何文件。");
        }

        try
        {
            return await _workflow.PrepareAsync(
                release,
                userConfirmed,
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (
            (exception is UpdateVerificationException
                or HttpRequestException
                or IOException
                or UnauthorizedAccessException)
                || exception is TaskCanceledException
                    && !cancellationToken.IsCancellationRequested)
        {
            return new(
                false,
                "更新包下载或正式签名者校验失败，未启动安装程序。");
        }
    }

    public UpdatePackageAuthenticodeInspection VerifyPackageAuthenticode(
        string packagePath)
    {
        if (_configuration is null)
        {
            return new(false, "update.disabled");
        }

        return _authenticodeVerifier.Verify(
            packagePath,
            _configuration.SignerSpkiSha256);
    }

    public void Dispose()
    {
        _httpClient.Dispose();
    }

    private sealed class PackageDownloader : IUpdatePackageDownloader
    {
        private readonly VerifiedUpdateDownloader _downloader;
        private readonly string _destinationDirectory;
        private readonly UpdatePackageAuthenticodeVerifier _authenticodeVerifier;
        private readonly string? _expectedSignerSpkiSha256;

        public PackageDownloader(
            HttpClient httpClient,
            string destinationDirectory,
            UpdatePackageAuthenticodeVerifier authenticodeVerifier,
            string? expectedSignerSpkiSha256)
        {
            _downloader = new VerifiedUpdateDownloader(httpClient);
            _destinationDirectory = destinationDirectory;
            _authenticodeVerifier = authenticodeVerifier;
            _expectedSignerSpkiSha256 = expectedSignerSpkiSha256;
        }

        public async ValueTask<string> DownloadAsync(
            UpdateRelease release,
            CancellationToken cancellationToken = default)
        {
            if (_expectedSignerSpkiSha256 is null)
            {
                throw new UpdateVerificationException(
                    "This build does not permit update downloads.");
            }

            var packagePath = await _downloader.DownloadAsync(
                release,
                _destinationDirectory,
                cancellationToken).ConfigureAwait(false);
            var inspection = _authenticodeVerifier.Verify(
                packagePath,
                _expectedSignerSpkiSha256);
            if (inspection.IsVerified)
            {
                return packagePath;
            }

            try
            {
                File.Delete(packagePath);
            }
            catch (Exception exception) when (exception is IOException
                or UnauthorizedAccessException)
            {
                throw new UpdateVerificationException(
                    $"The update signer verification failed ({inspection.ReasonCode}) and the rejected package could not be removed.");
            }

            throw new UpdateVerificationException(
                $"The update signer verification failed ({inspection.ReasonCode}).");
        }
    }
}
