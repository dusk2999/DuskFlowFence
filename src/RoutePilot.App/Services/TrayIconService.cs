using System.Windows;
using Forms = System.Windows.Forms;

namespace RoutePilot.App.Services;

public sealed class TrayIconService : IDisposable
{
    private readonly Func<Task> _exitRequested;
    private readonly Window _window;
    private readonly Forms.NotifyIcon _notifyIcon;
    private bool _disposed;

    public TrayIconService(Window window, Func<Task> exitRequested)
    {
        _window = window;
        _exitRequested = exitRequested;
        _notifyIcon = new Forms.NotifyIcon
        {
            Text = "RoutePilot",
            Icon = System.Drawing.SystemIcons.Shield,
            Visible = true,
            ContextMenuStrip = BuildMenu()
        };
        _notifyIcon.DoubleClick += (_, _) => ShowWindow();
    }

    private Forms.ContextMenuStrip BuildMenu()
    {
        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("Open", null, (_, _) => ShowWindow());
        menu.Items.Add("Exit", null, async (_, _) => await ExitAsync());
        return menu;
    }

    private async Task ExitAsync()
    {
        try
        {
            await _exitRequested();
        }
        catch
        {
            // The owner reports expected exit failures; keep the tray icon alive if anything unexpected escapes.
        }
    }

    private void ShowWindow()
    {
        _window.Show();
        _window.WindowState = WindowState.Normal;
        _window.Activate();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();
        _disposed = true;
    }
}
