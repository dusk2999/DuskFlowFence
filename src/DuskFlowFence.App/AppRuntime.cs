using System.Diagnostics;
using System.IO;
using System.Windows.Threading;
using DuskFlowFence.App.Core;
using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;

namespace DuskFlowFence.App;

internal sealed class AppRuntime : IAsyncDisposable
{
    private readonly Dispatcher _dispatcher;
    private readonly AtomicSettingsRepository _settingsRepository;
    private readonly SettingsWorkflow _settingsWorkflow;
    private readonly FirstRunWorkflow _firstRunWorkflow;
    private readonly DispatcherTimer _reconnectTimer;
    private bool _connecting;
    private bool _disposed;

    public AppRuntime(Dispatcher dispatcher, string settingsPath)
        : this(dispatcher, settingsPath, CreateDefaultServiceClient())
    {
    }

    internal AppRuntime(
        Dispatcher dispatcher,
        string settingsPath,
        IProtectionServiceClient serviceClient)
    {
        _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));
        _settingsRepository = new AtomicSettingsRepository(settingsPath);
        _settingsWorkflow = new SettingsWorkflow(_settingsRepository);
        _firstRunWorkflow = new FirstRunWorkflow(_settingsWorkflow);
        ServiceClient = serviceClient
            ?? throw new ArgumentNullException(nameof(serviceClient));
        ExitCoordinator = new ExitCoordinator(ServiceClient);
        UpdateService = new AppUpdateService(ServiceClient, ExitCoordinator);
        StatusViewModel = new MainStatusViewModel();
        PromptCoordinator = new OutagePromptCoordinator();
        ServiceChecks = WizardServiceChecks.Unknown;
        Settings = new DuskFlowFenceSettings();
        ServiceClient.ConnectionChanged += OnConnectionChanged;
        ServiceClient.StatusReceived += OnStatusReceived;
        ServiceClient.PromptRequested += OnPromptRequested;
        _reconnectTimer = new DispatcherTimer(
            TimeSpan.FromSeconds(5),
            DispatcherPriority.Background,
            OnReconnectTimer,
            dispatcher);
    }

    private static NamedPipeProtectionServiceClient CreateDefaultServiceClient() =>
        new NamedPipeProtectionServiceClient(
            new WindowsClientProcessIdentitySource(),
            new WindowsServicePipeServerIdentityVerifier(
                ResolveExpectedServiceExecutablePath()));

    private static string ResolveExpectedServiceExecutablePath()
    {
        var appDirectory = Path.GetFullPath(AppContext.BaseDirectory)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var installRoot = Directory.GetParent(appDirectory)?.FullName
            ?? throw new InvalidOperationException(
                "无法从应用目录定位 DuskFlowFence 安装根目录。");
        return Path.GetFullPath(Path.Combine(
            installRoot,
            "Service",
            "DuskFlowFence.Service.exe"));
    }

    public event EventHandler<StatusSnapshot>? VerifiedStatusApplied;

    public event EventHandler<StatusSnapshot>? AutomaticPromptRequested;

    public IProtectionServiceClient ServiceClient { get; }

    public ExitCoordinator ExitCoordinator { get; }

    public AppUpdateService UpdateService { get; }

    public MainStatusViewModel StatusViewModel { get; }

    public OutagePromptCoordinator PromptCoordinator { get; }

    public DuskFlowFenceSettings Settings { get; private set; }

    public WizardServiceChecks ServiceChecks { get; private set; }

    public async ValueTask InitializeAsync(CancellationToken cancellationToken = default)
    {
        Settings = await _settingsWorkflow.LoadAsync(cancellationToken)
            .ConfigureAwait(true);
        if (Settings.DiagnosticLogLevel == DiagnosticLogLevel.Detailed
            && Settings.GetEffectiveDiagnosticLogLevel(DateTimeOffset.UtcNow)
                == DiagnosticLogLevel.Normal)
        {
            Settings = Settings with
            {
                DiagnosticLogLevel = DiagnosticLogLevel.Normal,
                DetailedDiagnosticsExpiresAt = null,
            };
            await _settingsWorkflow.ValidateAndSaveAsync(
                Settings,
                requireProtectionReady: false,
                cancellationToken).ConfigureAwait(true);
        }

        await TryConnectAsync(cancellationToken).ConfigureAwait(true);
        _reconnectTimer.Start();
    }

    public async ValueTask<RuntimeOperationResult> TryConnectAsync(
        CancellationToken cancellationToken = default)
    {
        if (_connecting || _disposed)
        {
            return new(false, "连接操作正在进行。", "ipc.connect.in-progress");
        }

        if (ServiceClient.ConnectionState == ServiceConnectionState.Connected)
        {
            return new(true, "本机保护服务已连接。");
        }

        _connecting = true;
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken,
                timeout.Token);
            await ServiceClient.ConnectAsync(linked.Token).ConfigureAwait(true);
            var result = await ServiceClient.SendCommandAsync(
                ClientCommandKind.GetStatus,
                cancellationToken: cancellationToken).ConfigureAwait(true);
            return result.Code == CommandResultCode.Accepted
                ? new(true, "已请求服务状态。")
                : new(false, $"服务拒绝状态请求：{result.ReasonCode}", result.ReasonCode);
        }
        catch (Exception exception) when (exception is ServiceUnavailableException
            or ServiceTrustException
            or OperationCanceledException)
        {
            return new(false, exception.Message, "ipc.connect.failed");
        }
        finally
        {
            _connecting = false;
        }
    }

    public async ValueTask<RuntimeOperationResult> RefreshAsync(
        CancellationToken cancellationToken = default)
    {
        if (ServiceClient.ConnectionState != ServiceConnectionState.Connected)
        {
            return await TryConnectAsync(cancellationToken).ConfigureAwait(true);
        }

        return await SendSimpleCommandAsync(
            ClientCommandKind.RefreshObservation,
            cancellationToken).ConfigureAwait(true);
    }

    public async ValueTask<RuntimeOperationResult> StartProtectionAsync(
        CancellationToken cancellationToken = default)
    {
        if (!Settings.FirstRunCompleted)
        {
            return new(
                false,
                "首次向导尚未通过全部关键检查，不能启动保护。",
                "wizard.incomplete");
        }

        return await SendSimpleCommandAsync(
            ClientCommandKind.StartProtection,
            cancellationToken).ConfigureAwait(true);
    }

    public async ValueTask<RuntimeOperationResult> RunLeakSelfTestAsync(
        DuskFlowFenceSettings settings,
        CancellationToken cancellationToken = default)
    {
        var draft = settings with
        {
            FirstRunCompleted = Settings.FirstRunCompleted,
        };
        var local = draft.FirstRunCompleted
            ? await _settingsWorkflow.ValidateAndSaveAsync(
                draft,
                requireProtectionReady: true,
                cancellationToken).ConfigureAwait(true)
            : await _firstRunWorkflow.SaveDraftAsync(draft, cancellationToken)
                .ConfigureAwait(true);
        if (!local.Saved)
        {
            return new(false, FormatIssues(local.Issues), "settings.invalid");
        }

        Settings = draft;
        var revision = ServiceClient.LastVerifiedStatus?.SettingsRevision;
        var validation = await SendSettingsCommandAsync(
            ClientCommandKind.ValidateSettings,
            draft,
            revision,
            cancellationToken).ConfigureAwait(true);
        if (!validation.Succeeded)
        {
            return validation;
        }

        var saved = await SendSettingsCommandAsync(
            ClientCommandKind.SaveSettings,
            draft,
            revision,
            cancellationToken).ConfigureAwait(true);
        if (!saved.Succeeded)
        {
            return saved;
        }

        // The first-run gate belongs to normal user activation. A wizard self-test
        // deliberately asks the service to establish a temporary protected session
        // after strict draft validation, so the checks exercise real components.
        var started = await SendSimpleCommandAsync(
            ClientCommandKind.StartProtection,
            cancellationToken).ConfigureAwait(true);
        if (!started.Succeeded)
        {
            return new(
                false,
                $"自检保护会话未能启动：{started.Message}",
                started.ReasonCode);
        }

        return await SendSimpleCommandAsync(
            ClientCommandKind.RunLeakSelfTest,
            cancellationToken).ConfigureAwait(true);
    }

    public async ValueTask<RuntimeOperationResult> SaveSettingsAsync(
        DuskFlowFenceSettings settings,
        bool completingFirstRun,
        CancellationToken cancellationToken = default)
    {
        var candidate = settings with
        {
            FirstRunCompleted = completingFirstRun || settings.FirstRunCompleted,
        };
        if (completingFirstRun)
        {
            var readiness = FirstRunReadinessEvaluator.Evaluate(candidate, ServiceChecks);
            if (!readiness.CanComplete)
            {
                return new(
                    false,
                    "关键检查尚未全部通过：" + string.Join("、", readiness.BlockingCodes),
                    "wizard.not-ready");
            }
        }

        var validation = SettingsValidator.Validate(
            candidate,
            requireProtectionReady: completingFirstRun);
        if (!validation.IsValid)
        {
            return new(false, FormatIssues(validation.Issues), "settings.invalid");
        }

        if (ServiceClient.ConnectionState != ServiceConnectionState.Connected)
        {
            if (completingFirstRun)
            {
                return new(
                    false,
                    "后台服务未连接，不能完成首次向导。",
                    "ipc.not-connected");
            }

            var offlineSave = await _settingsWorkflow.ValidateAndSaveAsync(
                candidate,
                requireProtectionReady: false,
                cancellationToken).ConfigureAwait(true);
            if (!offlineSave.Saved)
            {
                return new(false, FormatIssues(offlineSave.Issues), "settings.invalid");
            }

            Settings = candidate;
            return new(
                true,
                "设置已原子保存，但后台服务未连接，尚未应用到保护会话。",
                "settings.saved-offline");
        }

        var revision = ServiceClient.LastVerifiedStatus?.SettingsRevision;
        var serviceValidation = await SendSettingsCommandAsync(
            ClientCommandKind.ValidateSettings,
            candidate,
            revision,
            cancellationToken).ConfigureAwait(true);
        if (!serviceValidation.Succeeded)
        {
            return serviceValidation;
        }

        var serviceSave = await SendSettingsCommandAsync(
            ClientCommandKind.SaveSettings,
            candidate,
            revision,
            cancellationToken).ConfigureAwait(true);
        if (!serviceSave.Succeeded)
        {
            return serviceSave;
        }

        var localSave = completingFirstRun
            ? await _firstRunWorkflow.CompleteAsync(
                candidate,
                ServiceChecks,
                cancellationToken).ConfigureAwait(true)
            : await _settingsWorkflow.ValidateAndSaveAsync(
                candidate,
                requireProtectionReady: false,
                cancellationToken).ConfigureAwait(true);
        if (!localSave.Saved)
        {
            return new(
                false,
                "服务已接受设置，但本机原子设置文件写入失败："
                    + FormatIssues(localSave.Issues),
                "settings.local-save.failed");
        }

        Settings = candidate;
        return new(true, completingFirstRun ? "首次向导已完成。" : "设置已保存并提交服务。");
    }

    public async ValueTask<RuntimeOperationResult> RevokeOverrideAsync(
        CancellationToken cancellationToken = default)
    {
        var outageId = ServiceClient.LastVerifiedStatus?.ActiveOutageId;
        return outageId is { } current
            ? await SendOutageCommandAsync(
                ClientCommandKind.RevokeCampusOverride,
                current,
                cancellationToken).ConfigureAwait(true)
            : new(false, "当前没有可撤销的手机断联临时授权。", "outage.none");
    }

    public async ValueTask<RuntimeOperationResult> HandleOutageChoiceAsync(
        OutageId outageId,
        MobileOutageChoice choice,
        bool riskConfirmed,
        CancellationToken cancellationToken = default)
    {
        if (!PromptCoordinator.IsCurrent(outageId))
        {
            return new(false, "该手机断联状态已经变化，旧操作已拒绝。", "outage.stale");
        }

        try
        {
            Guid? riskChallengeId = null;
            if (choice == MobileOutageChoice.AllowCampusForThisOutage)
            {
                if (!riskConfirmed)
                {
                    return new(
                        false,
                        "尚未确认校园出口风险，授权未提交。",
                        "ipc.campus-override-risk-not-confirmed");
                }

                var challenge = await ServiceClient.SendCommandAsync(
                    ClientCommandKind.RequestCampusOverrideRiskChallenge,
                    outageId,
                    riskConfirmed: false,
                    cancellationToken: cancellationToken).ConfigureAwait(true);
                if (challenge.Code != CommandResultCode.Accepted
                    || challenge.RiskChallengeId is not Guid issued
                    || issued == Guid.Empty)
                {
                    return new(
                        false,
                        $"服务未签发本次风险确认：{challenge.ReasonCode}",
                        challenge.ReasonCode);
                }
                riskChallengeId = issued;
            }

            var result = await ServiceClient.SendCommandAsync(
                OutagePromptCoordinator.ToCommand(choice),
                outageId,
                riskConfirmed,
                riskChallengeId,
                cancellationToken: cancellationToken).ConfigureAwait(true);
            if (result.Code == CommandResultCode.StaleOutage)
            {
                return new(false, "手机出口状态已经变化，旧授权未生效。", result.ReasonCode);
            }

            if (result.Code != CommandResultCode.Accepted)
            {
                return new(false, $"服务拒绝操作：{result.ReasonCode}", result.ReasonCode);
            }

            PromptCoordinator.MarkHandled(outageId);
            if (choice == MobileOutageChoice.OpenNetworkSettings)
            {
                OpenWindowsNetworkSettings();
            }

            return new(true, "服务已接受本次断联处理。", result.ReasonCode);
        }
        catch (ServiceUnavailableException exception)
        {
            return new(false, exception.Message, "ipc.command.failed");
        }
    }

    public async ValueTask<RuntimeOperationResult> ReopenBlockedStateAsync(
        CancellationToken cancellationToken = default)
    {
        var snapshot = ServiceClient.LastVerifiedStatus;
        if (snapshot is null
            || !PromptCoordinator.TryBeginManualPrompt(snapshot, out var outageId))
        {
            return new(false, "当前没有可处理的手机断联阻断状态。", "outage.none");
        }

        var result = await SendOutageCommandAsync(
            ClientCommandKind.ReopenBlockedStatePrompt,
            outageId,
            cancellationToken).ConfigureAwait(true);
        if (result.Succeeded)
        {
            AutomaticPromptRequested?.Invoke(this, snapshot);
        }

        return result;
    }

    public static void OpenWindowsNetworkSettings()
    {
        Process.Start(new ProcessStartInfo("ms-settings:network")
        {
            UseShellExecute = true,
        });
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _reconnectTimer.Stop();
        ServiceClient.ConnectionChanged -= OnConnectionChanged;
        ServiceClient.StatusReceived -= OnStatusReceived;
        ServiceClient.PromptRequested -= OnPromptRequested;
        await ServiceClient.DisposeAsync().ConfigureAwait(true);
        UpdateService.Dispose();
        await _settingsRepository.DisposeAsync().ConfigureAwait(true);
    }

    private async ValueTask<RuntimeOperationResult> SendSimpleCommandAsync(
        ClientCommandKind kind,
        CancellationToken cancellationToken)
    {
        if (ServiceClient.ConnectionState != ServiceConnectionState.Connected)
        {
            return new(false, "本机保护服务未连接。", "ipc.not-connected");
        }

        try
        {
            var result = await ServiceClient.SendCommandAsync(
                kind,
                cancellationToken: cancellationToken).ConfigureAwait(true);
            return result.Code == CommandResultCode.Accepted
                ? new(true, "服务已接受操作。", result.ReasonCode)
                : new(false, $"服务拒绝操作：{result.ReasonCode}", result.ReasonCode);
        }
        catch (ServiceUnavailableException exception)
        {
            return new(false, exception.Message, "ipc.command.failed");
        }
    }

    private async ValueTask<RuntimeOperationResult> SendOutageCommandAsync(
        ClientCommandKind kind,
        OutageId outageId,
        CancellationToken cancellationToken)
    {
        if (ServiceClient.ConnectionState != ServiceConnectionState.Connected)
        {
            return new(false, "本机保护服务未连接。", "ipc.not-connected");
        }

        try
        {
            var result = await ServiceClient.SendCommandAsync(
                kind,
                outageId,
                cancellationToken: cancellationToken).ConfigureAwait(true);
            return result.Code == CommandResultCode.Accepted
                ? new(true, "服务已接受操作。", result.ReasonCode)
                : new(false, $"服务拒绝操作：{result.ReasonCode}", result.ReasonCode);
        }
        catch (ServiceUnavailableException exception)
        {
            return new(false, exception.Message, "ipc.command.failed");
        }
    }

    private async ValueTask<RuntimeOperationResult> SendSettingsCommandAsync(
        ClientCommandKind kind,
        DuskFlowFenceSettings settings,
        long? expectedRevision,
        CancellationToken cancellationToken)
    {
        if (ServiceClient.ConnectionState != ServiceConnectionState.Connected)
        {
            return new(false, "本机保护服务未连接。", "ipc.not-connected");
        }

        try
        {
            var result = await ServiceClient.SendCommandAsync(
                kind,
                settings: settings,
                expectedSettingsRevision: expectedRevision,
                cancellationToken: cancellationToken).ConfigureAwait(true);
            return result.Code == CommandResultCode.Accepted
                ? new(true, "服务已接受设置操作。", result.ReasonCode)
                : new(false, $"服务拒绝设置：{result.ReasonCode}", result.ReasonCode);
        }
        catch (ServiceUnavailableException exception)
        {
            return new(false, exception.Message, "ipc.settings.failed");
        }
    }

    private void OnConnectionChanged(object? sender, ServiceConnectionChanged connection)
    {
        _ = _dispatcher.InvokeAsync(() =>
        {
            StatusViewModel.ApplyConnection(connection);
            if (connection.State != ServiceConnectionState.Connected)
            {
                ServiceChecks = WizardServiceChecks.Unknown;
            }
        });
    }

    private void OnStatusReceived(object? sender, VerifiedStatusReceived update)
    {
        _ = _dispatcher.InvokeAsync(() =>
        {
            PromptCoordinator.Observe(update.Snapshot);
            ServiceChecks = WizardServiceChecks.FromVerifiedStatus(update.Snapshot);
            StatusViewModel.ApplyVerifiedStatus(update.Snapshot);
            VerifiedStatusApplied?.Invoke(this, update.Snapshot);
        });
    }

    private void OnPromptRequested(object? sender, VerifiedStatusReceived update)
    {
        _ = _dispatcher.InvokeAsync(() =>
        {
            if (PromptCoordinator.TryBeginAutomaticPrompt(
                update.Snapshot,
                out _))
            {
                AutomaticPromptRequested?.Invoke(this, update.Snapshot);
            }
        });
    }

    private async void OnReconnectTimer(object? sender, EventArgs eventArgs)
    {
        if (ServiceClient.ConnectionState == ServiceConnectionState.Disconnected)
        {
            await TryConnectAsync().ConfigureAwait(true);
        }
    }

    private static string FormatIssues(IEnumerable<SettingsValidationIssue> issues)
    {
        return "设置校验失败：" + string.Join(
            "、",
            issues.Select(issue => issue.Code));
    }
}
