using System.IO;
using System.Windows;
using DuskFlowFence.App.Core;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;

namespace DuskFlowFence.App;

public partial class App : System.Windows.Application, IDisposable
{
    private SingleInstanceGuard? _singleInstance;
    private AppRuntime? _runtime;
    private MainWindow? _mainWindow;
    private TrayIconController? _tray;
    private SettingsWindow? _settingsWindow;
    private FirstRunWizardWindow? _wizardWindow;
    private bool _outagePromptOpen;
    private bool _exitRequestInProgress;
    private bool _isShuttingDown;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (!SingleInstanceGuard.TryAcquire(out _singleInstance))
        {
            System.Windows.MessageBox.Show(
                "DuskFlowFence 已经在当前 Windows 会话中运行。请使用托盘图标打开主界面。",
                "DuskFlowFence 已运行",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            Shutdown(0);
            return;
        }

        ThemeManager.ApplySystemTheme(this);
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        var appData = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "DuskFlowFence");
        Directory.CreateDirectory(appData);
        _runtime = new AppRuntime(Dispatcher, Path.Combine(appData, "settings.json"));
        _runtime.AutomaticPromptRequested += OnAutomaticPromptRequested;
        _mainWindow = new MainWindow(_runtime);
        MainWindow = _mainWindow;
        _tray = new TrayIconController(_runtime);
        _mainWindow.Show();

        try
        {
            await _runtime.InitializeAsync().ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is IOException
            or UnauthorizedAccessException
            or Configuration.SettingsStoreException)
        {
            System.Windows.MessageBox.Show(
                _mainWindow,
                $"无法读取或初始化本机设置：{exception.Message}",
                "初始化失败",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }

        if (!_runtime.Settings.FirstRunCompleted)
        {
            ShowFirstRunWizard(_mainWindow);
        }
        else
        {
            var start = await _runtime.StartProtectionAsync().ConfigureAwait(true);
            if (!start.Succeeded)
            {
                _mainWindow.BringToFront();
            }
        }
    }

    internal void ShowMainWindow()
    {
        _mainWindow?.BringToFront();
    }

    internal void ShowSettings(Window? owner)
    {
        if (_runtime is null || _isShuttingDown)
        {
            return;
        }

        if (_settingsWindow is { IsLoaded: true })
        {
            _settingsWindow.Activate();
            return;
        }

        _settingsWindow = new SettingsWindow(_runtime)
        {
            Owner = owner ?? _mainWindow,
        };
        _settingsWindow.Closed += (_, _) => _settingsWindow = null;
        _settingsWindow.ShowDialog();
    }

    internal void ShowFirstRunWizard(Window? owner)
    {
        if (_runtime is null || _isShuttingDown)
        {
            return;
        }

        if (_wizardWindow is { IsLoaded: true })
        {
            _wizardWindow.Activate();
            return;
        }

        _wizardWindow = new FirstRunWizardWindow(_runtime)
        {
            Owner = owner ?? _mainWindow,
        };
        _wizardWindow.Closed += (_, _) => _wizardWindow = null;
        _wizardWindow.ShowDialog();
    }

    internal async Task RequestExplicitExitAsync(Window? owner)
    {
        if (_runtime is null || _isShuttingDown || _exitRequestInProgress)
        {
            return;
        }

        _exitRequestInProgress = true;
        try
        {
            var confirmation = System.Windows.MessageBox.Show(
                owner,
                "退出会撤销 DuskFlowFence 的出口保护并恢复启动前网络。恢复后，仍在运行的 v2rayN 可能按 Windows 原路由通过校园网连接。\n\n只有后台服务签名确认恢复完成后，应用才会退出。是否继续？",
                "确认退出并恢复网络",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning,
                MessageBoxResult.No);
            if (confirmation != MessageBoxResult.Yes)
            {
                return;
            }

            var outcome = await _runtime.ExitCoordinator.ExitAndRestoreAsync(
                userConfirmed: true).ConfigureAwait(true);
            if (!outcome.IsCompleted)
            {
                System.Windows.MessageBox.Show(
                    owner,
                    outcome.Message,
                    "网络恢复未确认，应用仍在运行",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
                return;
            }

            _isShuttingDown = true;
            _runtime.AutomaticPromptRequested -= OnAutomaticPromptRequested;
            _tray?.Dispose();
            _tray = null;
            _settingsWindow?.Close();
            _wizardWindow?.Close();
            _mainWindow?.AllowClose();
            _mainWindow?.Close();
            await _runtime.DisposeAsync().ConfigureAwait(true);
            _runtime = null;
            Shutdown(0);
        }
        finally
        {
            if (!_isShuttingDown)
            {
                _exitRequestInProgress = false;
            }
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        Dispose();
        base.OnExit(e);
    }

    public void Dispose()
    {
        _tray?.Dispose();
        _tray = null;
        _singleInstance?.Dispose();
        _singleInstance = null;
        GC.SuppressFinalize(this);
    }

    private void OnAutomaticPromptRequested(object? sender, StatusSnapshot snapshot)
    {
        if (_runtime is null
            || _outagePromptOpen
            || snapshot.ActiveOutageId is not OutageId outageId)
        {
            return;
        }

        _outagePromptOpen = true;
        try
        {
            var prompt = new MobileOutageWindow
            {
                Owner = _mainWindow,
            };
            prompt.ShowDialog();
            var choice = prompt.Choice;
            var riskConfirmed = false;
            if (choice == MobileOutageChoice.AllowCampusForThisOutage)
            {
                var confirmation = new CampusRiskConfirmationWindow
                {
                    Owner = _mainWindow,
                };
                riskConfirmed = confirmation.ShowDialog() == true;
                if (!riskConfirmed)
                {
                    choice = MobileOutageChoice.ContinueBlocking;
                }
            }

            _ = HandleOutageChoiceAsync(outageId, choice, riskConfirmed);
        }
        finally
        {
            _outagePromptOpen = false;
        }
    }

    private async Task HandleOutageChoiceAsync(
        OutageId outageId,
        MobileOutageChoice choice,
        bool riskConfirmed)
    {
        if (_runtime is null)
        {
            return;
        }

        var result = await _runtime.HandleOutageChoiceAsync(
            outageId,
            choice,
            riskConfirmed).ConfigureAwait(true);
        if (!result.Succeeded)
        {
            System.Windows.MessageBox.Show(
                _mainWindow,
                result.Message,
                "断联处理未生效",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
    }

    private void OnDispatcherUnhandledException(
        object sender,
        System.Windows.Threading.DispatcherUnhandledExceptionEventArgs eventArgs)
    {
        System.Windows.MessageBox.Show(
            _mainWindow,
            "DuskFlowFence 界面发生未处理错误，即将退出。后台服务会在租约失效后执行恢复；界面不会声称恢复已经完成。\n\n"
                + eventArgs.Exception.Message,
            "界面异常",
            MessageBoxButton.OK,
            MessageBoxImage.Error);
        eventArgs.Handled = false;
    }
}
