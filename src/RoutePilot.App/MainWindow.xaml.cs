using System.ComponentModel;
using System.Windows;
using RoutePilot.App.Services;
using RoutePilot.Core.Services;
using RoutePilot.Core.ViewModels;

namespace RoutePilot.App;

public partial class MainWindow : Window, IDisposable
{
    private readonly TrayIconService _trayIconService;
    private readonly MainViewModel _viewModel;
    private bool _disposed;
    private bool _exitInProgress;
    private bool _exitRequested;

    public MainWindow()
    {
        InitializeComponent();
        _viewModel = new MainViewModel();
        DataContext = _viewModel;
        _trayIconService = new TrayIconService(this, ExitAsync);
        Loaded += async (_, _) => await LoadConfigGuardedAsync();
        Closing += async (_, args) => await HideAndSaveOnCloseAsync(args);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _trayIconService.Dispose();
        _disposed = true;
    }

    private async Task ExitAsync()
    {
        if (_exitInProgress || _exitRequested)
        {
            return;
        }

        _exitInProgress = true;
        try
        {
            var saved = await SaveConfigGuardedAsync("Could not exit because configuration could not be saved");
            if (!saved)
            {
                return;
            }

            _exitRequested = true;
            System.Windows.Application.Current.Shutdown();
        }
        catch (Exception ex)
        {
            _exitRequested = false;
            _viewModel.SetStatus($"Could not exit RoutePilot: {ex.Message}");
        }
        finally
        {
            if (!_exitRequested)
            {
                _exitInProgress = false;
            }
        }
    }

    private async Task LoadConfigGuardedAsync()
    {
        try
        {
            await _viewModel.LoadAsync(AppPaths.ConfigPath);
        }
        catch (Exception ex)
        {
            _viewModel.SetStatus($"Could not load configuration: {ex.Message}");
        }
    }

    private async Task HideAndSaveOnCloseAsync(CancelEventArgs args)
    {
        if (_exitRequested)
        {
            return;
        }

        args.Cancel = true;
        Hide();
        await SaveConfigGuardedAsync("Could not save configuration");
    }

    private async Task<bool> SaveConfigGuardedAsync(string failureMessage)
    {
        try
        {
            await SaveConfigAsync();
            return true;
        }
        catch (Exception ex)
        {
            _viewModel.SetStatus($"{failureMessage}: {ex.Message}");
            return false;
        }
    }

    private Task SaveConfigAsync()
        => ConfigStore.SaveAsync(AppPaths.ConfigPath, _viewModel.Config, CancellationToken.None);
}
