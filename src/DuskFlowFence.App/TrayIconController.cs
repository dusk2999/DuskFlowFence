using System.Drawing;
using System.Windows.Forms;
using DuskFlowFence.App.Core;

namespace DuskFlowFence.App;

internal sealed class TrayIconController : IDisposable
{
    private readonly AppRuntime _runtime;
    private readonly NotifyIcon _notifyIcon;
    private readonly ToolStripMenuItem _summaryItem;
    private readonly ToolStripMenuItem _handleBlockedItem;
    private readonly ToolStripMenuItem _revokeItem;
    private bool _disposed;

    public TrayIconController(AppRuntime runtime)
    {
        _runtime = runtime ?? throw new ArgumentNullException(nameof(runtime));
        _summaryItem = new ToolStripMenuItem("状态：不可用") { Enabled = false };
        _handleBlockedItem = new ToolStripMenuItem(
            "处理阻断状态",
            image: null,
            async (_, _) => await InvokeAsync(HandleBlockedAsync).ConfigureAwait(true));
        _revokeItem = new ToolStripMenuItem(
            "撤销本次校园授权",
            image: null,
            async (_, _) => await InvokeAsync(RevokeAsync).ConfigureAwait(true));
        var menu = new ContextMenuStrip();
        menu.Items.Add(new ToolStripMenuItem(
            "打开主界面",
            image: null,
            (_, _) => InvokeOnDispatcher(() => CurrentApp.ShowMainWindow())));
        menu.Items.Add(_summaryItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(_handleBlockedItem);
        menu.Items.Add(_revokeItem);
        menu.Items.Add(new ToolStripMenuItem(
            "打开网络设置",
            image: null,
            (_, _) => AppRuntime.OpenWindowsNetworkSettings()));
        menu.Items.Add(new ToolStripMenuItem(
            "DuskFlowFence 设置",
            image: null,
            (_, _) => InvokeOnDispatcher(() => CurrentApp.ShowSettings(null))));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(new ToolStripMenuItem(
            "退出应用并恢复网络",
            image: null,
            (_, _) => InvokeOnDispatcher(async () =>
                await CurrentApp.RequestExplicitExitAsync(null).ConfigureAwait(true))));
        menu.Opening += (_, _) => UpdateFromStatus();
        _notifyIcon = new NotifyIcon
        {
            Icon = (Icon)SystemIcons.Shield.Clone(),
            Text = "DuskFlowFence · 状态不可用",
            Visible = true,
            ContextMenuStrip = menu,
        };
        _notifyIcon.DoubleClick += (_, _) =>
            InvokeOnDispatcher(() => CurrentApp.ShowMainWindow());
        runtime.VerifiedStatusApplied += OnVerifiedStatusApplied;
        runtime.StatusViewModel.PropertyChanged += OnViewModelChanged;
        UpdateFromStatus();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _runtime.VerifiedStatusApplied -= OnVerifiedStatusApplied;
        _runtime.StatusViewModel.PropertyChanged -= OnViewModelChanged;
        _notifyIcon.Visible = false;
        _notifyIcon.ContextMenuStrip?.Dispose();
        _notifyIcon.Icon?.Dispose();
        _notifyIcon.Dispose();
    }

    private static App CurrentApp => (App)System.Windows.Application.Current;

    private async Task HandleBlockedAsync()
    {
        var result = await _runtime.ReopenBlockedStateAsync().ConfigureAwait(true);
        if (!result.Succeeded)
        {
            ShowError(result.Message);
        }
    }

    private async Task RevokeAsync()
    {
        var result = await _runtime.RevokeOverrideAsync().ConfigureAwait(true);
        if (!result.Succeeded)
        {
            ShowError(result.Message);
        }
    }

    private static async ValueTask InvokeAsync(Func<Task> operation)
    {
        var operationTask = await System.Windows.Application.Current.Dispatcher
            .InvokeAsync(operation);
        await operationTask.ConfigureAwait(true);
    }

    private static void InvokeOnDispatcher(Action action)
    {
        _ = System.Windows.Application.Current.Dispatcher.InvokeAsync(action);
    }

    private static void InvokeOnDispatcher(Func<Task> action)
    {
        _ = System.Windows.Application.Current.Dispatcher.InvokeAsync(action);
    }

    private void OnVerifiedStatusApplied(object? sender, DuskFlowFence.Ipc.StatusSnapshot snapshot)
    {
        UpdateFromStatus();
    }

    private void OnViewModelChanged(
        object? sender,
        System.ComponentModel.PropertyChangedEventArgs eventArgs)
    {
        UpdateFromStatus();
    }

    private void UpdateFromStatus()
    {
        if (_disposed)
        {
            return;
        }

        var status = _runtime.StatusViewModel.Current;
        _summaryItem.Text = $"状态：{status.OverallState}";
        _handleBlockedItem.Enabled = status.CanHandleBlockedState;
        _revokeItem.Enabled = status.CanRevokeAuthorization;
        var tooltip = $"DuskFlowFence · {status.OverallState}";
        _notifyIcon.Text = tooltip.Length <= 63 ? tooltip : tooltip[..63];
    }

    private static void ShowError(string message)
    {
        System.Windows.MessageBox.Show(
            message,
            "操作未完成",
            System.Windows.MessageBoxButton.OK,
            System.Windows.MessageBoxImage.Warning);
    }
}
