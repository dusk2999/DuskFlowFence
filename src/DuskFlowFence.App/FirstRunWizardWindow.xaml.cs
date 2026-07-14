using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using DuskFlowFence.App.Core;
using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;
using Microsoft.Win32;

namespace DuskFlowFence.App;

public partial class FirstRunWizardWindow : Window
{
    private readonly AppRuntime _runtime;
    private readonly List<RememberedNetwork> _rememberedNetworks;
    private bool _loading;

    internal FirstRunWizardWindow(AppRuntime runtime)
    {
        _runtime = runtime ?? throw new ArgumentNullException(nameof(runtime));
        _rememberedNetworks = [.. runtime.Settings.RememberedNetworks];
        InitializeComponent();
        WizardDohPresetCombo.ItemsSource = DohPresets.All;
        LoadSettings(runtime.Settings);
        _runtime.VerifiedStatusApplied += OnVerifiedStatusApplied;
        UpdateFromService();
    }

    private void LoadSettings(DuskFlowFenceSettings settings)
    {
        _loading = true;
        try
        {
            WizardV2rayNPathText.Text = settings.V2rayNPath ?? string.Empty;
            WizardCampusProbeText.Text = settings.CampusProbeUri;
            WizardCampusSsidsText.Text = JoinLines(settings.CampusSsids);
            WizardDomainsText.Text = JoinLines(settings.CampusInternalDomains);
            WizardCidrsText.Text = JoinLines(settings.CampusIpv4Cidrs);
            var doh = settings.ExternalDoh ?? DohPresets.All[0];
            WizardDohNameText.Text = doh.DisplayName;
            WizardDohEndpointText.Text = doh.Endpoint;
            WizardDohHostText.Text = doh.TlsHostName;
            WizardBootstrapText.Text = JoinLines(doh.BootstrapAddresses);
            WizardStartWithWindowsCheck.IsChecked = settings.StartWithWindows;
            if (settings.ExternalDoh is null)
            {
                WizardDohPresetCombo.SelectedItem = DohPresets.All[0];
            }
        }
        finally
        {
            _loading = false;
        }
    }

    private async void OnRefreshClicked(object sender, RoutedEventArgs eventArgs)
    {
        WizardStatusText.Text = "正在连接服务并刷新检测…";
        var result = await _runtime.RefreshAsync().ConfigureAwait(true);
        WizardStatusText.Text = result.Message;
        UpdateFromService();
    }

    private async void OnRunSelfTestClicked(object sender, RoutedEventArgs eventArgs)
    {
        DuskFlowFenceSettings settings;
        try
        {
            settings = BuildSettings();
        }
        catch (FormatException exception)
        {
            WizardStatusText.Text = exception.Message;
            return;
        }

        WizardStatusText.Text = "正在提交设置并启动完整泄漏自检…";
        var result = await _runtime.RunLeakSelfTestAsync(settings).ConfigureAwait(true);
        WizardStatusText.Text = result.Message;
        if (!result.Succeeded)
        {
            System.Windows.MessageBox.Show(
                this,
                result.Message,
                "自检未启动",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
    }

    private async void OnFinishClicked(object sender, RoutedEventArgs eventArgs)
    {
        var settings = BuildSettings();
        var readiness = FirstRunReadinessEvaluator.Evaluate(
            settings,
            _runtime.ServiceChecks);
        if (RiskReadCheck.IsChecked != true || !readiness.CanComplete)
        {
            WizardStatusText.Text = "仍有关键项未通过，不能启动保护。";
            return;
        }

        WizardStatusText.Text = "正在保存设置并等待后台服务确认…";
        var result = await _runtime.SaveSettingsAsync(
            settings,
            completingFirstRun: true).ConfigureAwait(true);
        if (!result.Succeeded)
        {
            WizardStatusText.Text = result.Message;
            System.Windows.MessageBox.Show(
                this,
                result.Message,
                "首次设置未完成",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        try
        {
            StartupRegistrationService.Apply(settings.StartWithWindows);
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException
            or InvalidOperationException)
        {
            System.Windows.MessageBox.Show(
                this,
                $"设置已通过，但开机启动项未能更新：{exception.Message}",
                "开机启动未应用",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }

        var start = await _runtime.StartProtectionAsync().ConfigureAwait(true);
        if (!start.Succeeded)
        {
            System.Windows.MessageBox.Show(
                this,
                $"首次设置已保存，但保护尚未启动：{start.Message}",
                "保护未启动",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }

        DialogResult = true;
    }

    private void OnReadinessInputChanged(object sender, RoutedEventArgs eventArgs)
    {
        UpdateFinishState();
    }

    private void OnVerifiedStatusApplied(object? sender, StatusSnapshot snapshot)
    {
        UpdateFromService();
    }

    private void UpdateFromService()
    {
        var checks = _runtime.ServiceChecks;
        WizardChecksList.ItemsSource = checks.All;
        WizardServiceStateText.Text = FormatCheck(checks.Service);
        WizardV2rayNStateText.Text = FormatCheck(checks.V2rayN);
        WizardTunStateText.Text = FormatCheck(checks.TunAndCore);
        var snapshot = _runtime.ServiceClient.LastVerifiedStatus;
        WizardInterfacesGrid.ItemsSource = snapshot?.Interfaces ?? [];
        if (snapshot?.V2rayNPath is { Length: > 0 } detectedPath
            && string.IsNullOrWhiteSpace(WizardV2rayNPathText.Text))
        {
            WizardV2rayNPathText.Text = detectedPath;
        }

        UpdateFinishState();
    }

    private void UpdateFinishState()
    {
        try
        {
            var readiness = FirstRunReadinessEvaluator.Evaluate(
                BuildSettings(),
                _runtime.ServiceChecks);
            FinishButton.IsEnabled = RiskReadCheck.IsChecked == true
                && readiness.CanComplete;
            WizardStatusText.Text = readiness.CanComplete
                ? "全部关键检查已通过，可以完成向导。"
                : $"仍有 {readiness.BlockingCodes.Count} 个关键项未通过。";
        }
        catch (FormatException exception)
        {
            FinishButton.IsEnabled = false;
            WizardStatusText.Text = exception.Message;
        }
    }

    private DuskFlowFenceSettings BuildSettings()
    {
        if (string.IsNullOrWhiteSpace(WizardV2rayNPathText.Text))
        {
            throw new FormatException("请定位 v2rayN.exe。 ");
        }

        return _runtime.Settings with
        {
            CampusProbeUri = WizardCampusProbeText.Text.Trim(),
            CampusSsids = SplitLines(WizardCampusSsidsText.Text),
            CampusInternalDomains = SplitLines(WizardDomainsText.Text),
            CampusIpv4Cidrs = SplitLines(WizardCidrsText.Text),
            ExternalDoh = new DohProfile
            {
                DisplayName = WizardDohNameText.Text.Trim(),
                Endpoint = WizardDohEndpointText.Text.Trim(),
                TlsHostName = WizardDohHostText.Text.Trim(),
                BootstrapAddresses = SplitLines(WizardBootstrapText.Text),
            },
            V2rayNPath = WizardV2rayNPathText.Text.Trim(),
            StartWithWindows = WizardStartWithWindowsCheck.IsChecked == true,
            RememberedNetworks = [.. _rememberedNetworks],
            FirstRunCompleted = false,
        };
    }

    private void OnBrowseV2rayN(object sender, RoutedEventArgs eventArgs)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "选择 v2rayN.exe",
            Filter = "v2rayN (v2rayN.exe)|v2rayN.exe|可执行文件 (*.exe)|*.exe",
            CheckFileExists = true,
        };
        if (dialog.ShowDialog(this) == true)
        {
            WizardV2rayNPathText.Text = dialog.FileName;
            UpdateFinishState();
        }
    }

    private void OnDohPresetChanged(object sender, SelectionChangedEventArgs eventArgs)
    {
        if (_loading || WizardDohPresetCombo.SelectedItem is not DohProfile profile)
        {
            return;
        }

        WizardDohNameText.Text = profile.DisplayName;
        WizardDohEndpointText.Text = profile.Endpoint;
        WizardDohHostText.Text = profile.TlsHostName;
        WizardBootstrapText.Text = JoinLines(profile.BootstrapAddresses);
        UpdateFinishState();
    }

    private async void OnRememberCampusClicked(object sender, RoutedEventArgs eventArgs)
    {
        await RememberSelectedInterfaceAsync(RememberedInterfaceRole.Campus)
            .ConfigureAwait(true);
    }

    private async void OnRememberMobileClicked(object sender, RoutedEventArgs eventArgs)
    {
        await RememberSelectedInterfaceAsync(RememberedInterfaceRole.Mobile)
            .ConfigureAwait(true);
    }

    private async void OnRememberIgnoreClicked(object sender, RoutedEventArgs eventArgs)
    {
        await RememberSelectedInterfaceAsync(RememberedInterfaceRole.Ignore)
            .ConfigureAwait(true);
    }

    private async ValueTask RememberSelectedInterfaceAsync(RememberedInterfaceRole role)
    {
        if (WizardInterfacesGrid.SelectedItem is not InterfaceStatus status)
        {
            WizardStatusText.Text = "请先选择一个接口。";
            return;
        }

        if (!status.CanConfirmRole
            || status.FingerprintId is not { Length: 64 } fingerprint
            || !fingerprint.All(char.IsAsciiHexDigit))
        {
            WizardStatusText.Text =
                $"“{status.FriendlyName}”没有可确认的服务脱敏指纹，未保存角色。";
            return;
        }

        _rememberedNetworks.RemoveAll(item => string.Equals(
            item.FingerprintId,
            fingerprint,
            StringComparison.Ordinal));
        _rememberedNetworks.Add(new RememberedNetwork
        {
            FingerprintId = fingerprint,
            Role = role,
            ConfirmedAt = DateTimeOffset.UtcNow,
            DisplayLabel = status.FriendlyName,
        });
        WizardStatusText.Text = "正在保存接口角色并要求后台服务重新检测…";
        DuskFlowFenceSettings candidate;
        try
        {
            candidate = BuildSettings();
        }
        catch (FormatException exception)
        {
            WizardStatusText.Text = exception.Message;
            return;
        }

        var save = await _runtime.SaveSettingsAsync(
            candidate,
            completingFirstRun: false).ConfigureAwait(true);
        if (!save.Succeeded)
        {
            WizardStatusText.Text = save.Message;
            return;
        }

        var refresh = await _runtime.RefreshAsync().ConfigureAwait(true);
        WizardStatusText.Text = refresh.Succeeded
            ? "接口角色已保存，等待后台服务签名新检测结果。"
            : refresh.Message;
    }

    private void OnInterfaceSelectionChanged(
        object sender,
        SelectionChangedEventArgs eventArgs)
    {
        var canConfirm = WizardInterfacesGrid.SelectedItem is InterfaceStatus
        {
            CanConfirmRole: true,
            FingerprintId.Length: 64,
        };
        RememberCampusButton.IsEnabled = canConfirm;
        RememberMobileButton.IsEnabled = canConfirm;
        RememberIgnoreButton.IsEnabled = canConfirm;
    }

    private void OnClosed(object? sender, EventArgs eventArgs)
    {
        _runtime.VerifiedStatusApplied -= OnVerifiedStatusApplied;
    }

    private static string FormatCheck(WizardCheck check) =>
        $"{check.State} · {check.Reason}";

    private static string[] SplitLines(string value) =>
        value.Split(
                ['\r', '\n', ',', ';'],
                StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

    private static string JoinLines(IEnumerable<string> values) =>
        string.Join(Environment.NewLine, values);
}
