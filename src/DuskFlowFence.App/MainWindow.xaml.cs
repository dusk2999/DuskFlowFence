using System.ComponentModel;
using System.Windows;

namespace DuskFlowFence.App;

public partial class MainWindow : Window
{
    private readonly AppRuntime _runtime;
    private bool _allowClose;

    internal MainWindow(AppRuntime runtime)
    {
        _runtime = runtime ?? throw new ArgumentNullException(nameof(runtime));
        InitializeComponent();
        DataContext = runtime.StatusViewModel;
    }

    internal void AllowClose()
    {
        _allowClose = true;
    }

    internal void BringToFront()
    {
        Show();
        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }

        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
    }

    private async void OnRefreshClicked(object sender, RoutedEventArgs eventArgs)
    {
        var result = await _runtime.RefreshAsync().ConfigureAwait(true);
        if (!result.Succeeded)
        {
            ShowOperationError(result);
        }
    }

    private async void OnSelfTestClicked(object sender, RoutedEventArgs eventArgs)
    {
        var result = await _runtime.RunLeakSelfTestAsync(_runtime.Settings)
            .ConfigureAwait(true);
        if (!result.Succeeded)
        {
            ShowOperationError(result);
            return;
        }

        System.Windows.MessageBox.Show(
            this,
            "后台服务已开始执行 TCP、UDP、DNS、IPv6 与恢复能力自检。结果会显示在签名状态中。",
            "泄漏自检",
            MessageBoxButton.OK,
            MessageBoxImage.Information);
    }

    private async void OnHandleBlockedClicked(object sender, RoutedEventArgs eventArgs)
    {
        var result = await _runtime.ReopenBlockedStateAsync().ConfigureAwait(true);
        if (!result.Succeeded)
        {
            ShowOperationError(result);
        }
    }

    private async void OnRevokeClicked(object sender, RoutedEventArgs eventArgs)
    {
        var result = await _runtime.RevokeOverrideAsync().ConfigureAwait(true);
        if (!result.Succeeded)
        {
            ShowOperationError(result);
        }
    }

    private void OnSettingsClicked(object sender, RoutedEventArgs eventArgs)
    {
        ((App)System.Windows.Application.Current).ShowSettings(this);
    }

    private void OnWizardClicked(object sender, RoutedEventArgs eventArgs)
    {
        ((App)System.Windows.Application.Current).ShowFirstRunWizard(this);
    }

    private async void OnExitClicked(object sender, RoutedEventArgs eventArgs)
    {
        await ((App)System.Windows.Application.Current).RequestExplicitExitAsync(this)
            .ConfigureAwait(true);
    }

    private void OnClosing(object? sender, CancelEventArgs eventArgs)
    {
        if (_allowClose)
        {
            return;
        }

        eventArgs.Cancel = true;
        if (_runtime.Settings.WindowCloseBehavior
            == Configuration.WindowCloseBehavior.MinimizeToTray)
        {
            Hide();
            return;
        }

        _ = ((App)System.Windows.Application.Current).RequestExplicitExitAsync(this);
    }

    private void ShowOperationError(RuntimeOperationResult result)
    {
        System.Windows.MessageBox.Show(
            this,
            result.Message,
            "操作未完成",
            MessageBoxButton.OK,
            MessageBoxImage.Warning);
    }
}
