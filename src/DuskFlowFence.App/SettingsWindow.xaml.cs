using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using DuskFlowFence.App.Core;
using DuskFlowFence.Configuration;
using DuskFlowFence.Update;
using Microsoft.Win32;
using Domain = DuskFlowFence.Domain;

namespace DuskFlowFence.App;

public partial class SettingsWindow : Window
{
    private readonly AppRuntime _runtime;
    private RememberedNetwork[] _rememberedNetworks;
    private bool _loading;
    private bool _firstRunCompleted;
    private DateTimeOffset? _detailedExpiresAt;

    internal SettingsWindow(AppRuntime runtime)
    {
        _runtime = runtime ?? throw new ArgumentNullException(nameof(runtime));
        _rememberedNetworks = runtime.Settings.RememberedNetworks;
        InitializeComponent();
        DohPresetCombo.ItemsSource = DohPresets.All;
        LoadSettings(runtime.Settings);
    }

    private void LoadSettings(DuskFlowFenceSettings settings)
    {
        _loading = true;
        try
        {
            CampusProbeText.Text = settings.CampusProbeUri;
            _firstRunCompleted = settings.FirstRunCompleted;
            CampusSsidsText.Text = JoinLines(settings.CampusSsids);
            CampusDomainsText.Text = JoinLines(settings.CampusInternalDomains);
            CampusCidrsText.Text = JoinLines(settings.CampusIpv4Cidrs);
            _rememberedNetworks = settings.RememberedNetworks;
            RememberedNetworksGrid.ItemsSource = settings.RememberedNetworks;
            DohDisplayNameText.Text = settings.ExternalDoh?.DisplayName ?? string.Empty;
            DohEndpointText.Text = settings.ExternalDoh?.Endpoint ?? string.Empty;
            DohTlsHostText.Text = settings.ExternalDoh?.TlsHostName ?? string.Empty;
            DohBootstrapText.Text = JoinLines(
                settings.ExternalDoh?.BootstrapAddresses ?? []);
            AdditionalDohAddressesText.Text = JoinLines(
                settings.AdditionalDohAddresses);
            V2rayNPathText.Text = settings.V2rayNPath ?? string.Empty;
            CooldownText.Text = settings.PromptCooldownSeconds.ToString(
                CultureInfo.InvariantCulture);
            StartWithWindowsCheck.IsChecked = settings.StartWithWindows;
            CheckUpdatesCheck.IsChecked = settings.CheckForUpdates;
            NormalLoggingCheck.IsChecked = settings.NormalLoggingEnabled;
            _detailedExpiresAt = settings.DetailedDiagnosticsExpiresAt;
            DetailedLoggingCheck.IsChecked = settings.GetEffectiveDiagnosticLogLevel(
                DateTimeOffset.UtcNow) == DiagnosticLogLevel.Detailed;
            CloseBehaviorCombo.SelectedIndex = settings.WindowCloseBehavior
                == WindowCloseBehavior.MinimizeToTray ? 0 : 1;
            UpdateDetailedExpiryText();
        }
        finally
        {
            _loading = false;
        }
    }

    private async void OnSaveClicked(object sender, RoutedEventArgs eventArgs)
    {
        DuskFlowFenceSettings candidate;
        try
        {
            candidate = BuildSettings();
        }
        catch (Exception exception) when (exception is FormatException
            or OverflowException)
        {
            StatusText.Text = exception.Message;
            return;
        }

        StatusText.Text = "正在校验并保存…";
        var result = await _runtime.SaveSettingsAsync(
            candidate,
            completingFirstRun: false).ConfigureAwait(true);
        if (!result.Succeeded)
        {
            StatusText.Text = result.Message;
            System.Windows.MessageBox.Show(
                this,
                result.Message,
                "设置未保存",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        try
        {
            StartupRegistrationService.Apply(candidate.StartWithWindows);
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException
            or InvalidOperationException)
        {
            System.Windows.MessageBox.Show(
                this,
                $"设置已保存，但开机启动项未能更新：{exception.Message}",
                "开机启动未应用",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }

        StatusText.Text = result.Message;
        DialogResult = true;
    }

    private DuskFlowFenceSettings BuildSettings()
    {
        if (!int.TryParse(
                CooldownText.Text,
                NumberStyles.Integer,
                CultureInfo.InvariantCulture,
                out var cooldown))
        {
            throw new FormatException("冷却时间必须是 5 到 10 之间的整数。");
        }

        var dohValuesPresent = !string.IsNullOrWhiteSpace(DohDisplayNameText.Text)
            || !string.IsNullOrWhiteSpace(DohEndpointText.Text)
            || !string.IsNullOrWhiteSpace(DohTlsHostText.Text)
            || !string.IsNullOrWhiteSpace(DohBootstrapText.Text);
        var detailed = DetailedLoggingCheck.IsChecked == true;
        if (detailed && (_detailedExpiresAt is null
            || _detailedExpiresAt <= DateTimeOffset.UtcNow))
        {
            _detailedExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30);
        }

        var closeBehavior = CloseBehaviorCombo.SelectedItem is ComboBoxItem item
            && string.Equals(
                item.Tag?.ToString(),
                nameof(WindowCloseBehavior.ConfirmExit),
                StringComparison.Ordinal)
            ? WindowCloseBehavior.ConfirmExit
            : WindowCloseBehavior.MinimizeToTray;
        return _runtime.Settings with
        {
            CampusProbeUri = CampusProbeText.Text.Trim(),
            CampusSsids = SplitLines(CampusSsidsText.Text),
            CampusInternalDomains = SplitLines(CampusDomainsText.Text),
            CampusIpv4Cidrs = SplitLines(CampusCidrsText.Text),
            ExternalDoh = dohValuesPresent
                ? new DohProfile
                {
                    DisplayName = DohDisplayNameText.Text.Trim(),
                    Endpoint = DohEndpointText.Text.Trim(),
                    TlsHostName = DohTlsHostText.Text.Trim(),
                    BootstrapAddresses = SplitLines(DohBootstrapText.Text),
                }
                : null,
            AdditionalDohAddresses = SplitLines(AdditionalDohAddressesText.Text),
            PromptCooldownSeconds = cooldown,
            V2rayNPath = string.IsNullOrWhiteSpace(V2rayNPathText.Text)
                ? null
                : V2rayNPathText.Text.Trim(),
            StartWithWindows = StartWithWindowsCheck.IsChecked == true,
            CheckForUpdates = CheckUpdatesCheck.IsChecked == true,
            NormalLoggingEnabled = NormalLoggingCheck.IsChecked == true,
            DiagnosticLogLevel = detailed
                ? DiagnosticLogLevel.Detailed
                : DiagnosticLogLevel.Normal,
            DetailedDiagnosticsExpiresAt = detailed ? _detailedExpiresAt : null,
            WindowCloseBehavior = closeBehavior,
            RememberedNetworks = _rememberedNetworks,
            FirstRunCompleted = _firstRunCompleted,
        };
    }

    private void OnDohPresetChanged(object sender, SelectionChangedEventArgs eventArgs)
    {
        if (_loading || DohPresetCombo.SelectedItem is not DohProfile profile)
        {
            return;
        }

        DohDisplayNameText.Text = profile.DisplayName;
        DohEndpointText.Text = profile.Endpoint;
        DohTlsHostText.Text = profile.TlsHostName;
        DohBootstrapText.Text = JoinLines(profile.BootstrapAddresses);
    }

    private void OnBrowseV2rayN(object sender, RoutedEventArgs eventArgs)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "选择 v2rayN.exe",
            Filter = "v2rayN (v2rayN.exe)|v2rayN.exe|可执行文件 (*.exe)|*.exe",
            CheckFileExists = true,
            Multiselect = false,
        };
        if (dialog.ShowDialog(this) == true)
        {
            V2rayNPathText.Text = dialog.FileName;
        }
    }

    private void OnSetRememberedCampusClicked(object sender, RoutedEventArgs eventArgs) =>
        ChangeSelectedRememberedRole(Domain.RememberedInterfaceRole.Campus);

    private void OnSetRememberedMobileClicked(object sender, RoutedEventArgs eventArgs) =>
        ChangeSelectedRememberedRole(Domain.RememberedInterfaceRole.Mobile);

    private void OnSetRememberedIgnoredClicked(object sender, RoutedEventArgs eventArgs) =>
        ChangeSelectedRememberedRole(Domain.RememberedInterfaceRole.Ignore);

    private void OnDeleteRememberedClicked(object sender, RoutedEventArgs eventArgs)
    {
        if (RememberedNetworksGrid.SelectedItem is not RememberedNetwork selected)
        {
            StatusText.Text = "请先选择一条已记忆网络。";
            return;
        }

        _rememberedNetworks = _rememberedNetworks
            .Where(item => !string.Equals(
                item.FingerprintId,
                selected.FingerprintId,
                StringComparison.Ordinal))
            .ToArray();
        RefreshRememberedNetworks();
        StatusText.Text = "已从当前编辑内容删除；保存设置后生效。";
    }

    private void ChangeSelectedRememberedRole(
        Domain.RememberedInterfaceRole role)
    {
        if (RememberedNetworksGrid.SelectedItem is not RememberedNetwork selected)
        {
            StatusText.Text = "请先选择一条已记忆网络。";
            return;
        }

        _rememberedNetworks = _rememberedNetworks
            .Select(item => string.Equals(
                    item.FingerprintId,
                    selected.FingerprintId,
                    StringComparison.Ordinal)
                ? item with
                {
                    Role = role,
                    ConfirmedAt = DateTimeOffset.UtcNow,
                }
                : item)
            .ToArray();
        RefreshRememberedNetworks();
        StatusText.Text = "角色已在当前编辑内容中更新；保存设置后生效。";
    }

    private void RefreshRememberedNetworks()
    {
        RememberedNetworksGrid.ItemsSource = null;
        RememberedNetworksGrid.ItemsSource = _rememberedNetworks;
    }

    private void OnDetailedLoggingChanged(object sender, RoutedEventArgs eventArgs)
    {
        if (!_loading && DetailedLoggingCheck.IsChecked == true)
        {
            _detailedExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30);
        }
        else if (!_loading && DetailedLoggingCheck.IsChecked != true)
        {
            _detailedExpiresAt = null;
        }

        UpdateDetailedExpiryText();
    }

    private void OnDisableDetailedClicked(object sender, RoutedEventArgs eventArgs)
    {
        DetailedLoggingCheck.IsChecked = false;
        _detailedExpiresAt = null;
        UpdateDetailedExpiryText();
    }

    private void UpdateDetailedExpiryText()
    {
        DetailedExpiryText.Text = DetailedLoggingCheck.IsChecked == true
            && _detailedExpiresAt is DateTimeOffset expires
            ? $"将在 {expires.ToLocalTime():HH:mm:ss} 自动关闭；可随时提前关闭并保存。"
            : "详细诊断当前关闭。节点密钥、UUID、密码和订阅令牌始终不得记录。";
    }

    private void OnResetClicked(object sender, RoutedEventArgs eventArgs)
    {
        var confirmation = System.Windows.MessageBox.Show(
            this,
            "恢复默认会清空当前页面中的自定义网络、DoH 和 v2rayN 路径。只有点击“保存设置”后才会生效。是否继续？",
            "恢复默认设置",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning,
            MessageBoxResult.No);
        if (confirmation == MessageBoxResult.Yes)
        {
            LoadSettings(new DuskFlowFenceSettings
            {
                FirstRunCompleted = false,
            });
            DohPresetCombo.SelectedItem = DohPresets.All[0];
            StatusText.Text = "已载入默认值，尚未保存。";
        }
    }

    private void OnExportDiagnosticsClicked(object sender, RoutedEventArgs eventArgs)
    {
        var confirmation = System.Windows.MessageBox.Show(
            this,
            "将导出：产品与时间清单、设置数量摘要、签名状态摘要、自检结果和脱敏接口角色。\n\n不会导出访问域名、节点密钥、订阅令牌、完整代理链接或服务日志。继续吗？",
            "确认导出脱敏诊断摘要",
            MessageBoxButton.YesNo,
            MessageBoxImage.Information,
            MessageBoxResult.No);
        if (confirmation != MessageBoxResult.Yes)
        {
            return;
        }

        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Title = "导出脱敏诊断摘要",
            Filter = "ZIP 诊断包 (*.zip)|*.zip",
            FileName = $"DuskFlowFence-diagnostics-{DateTime.Now:yyyyMMdd-HHmmss}.zip",
            AddExtension = true,
            DefaultExt = ".zip",
        };
        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        try
        {
            DiagnosticExportService.Export(
                dialog.FileName,
                BuildSettings(),
                _runtime.ServiceClient.LastVerifiedStatus);
            StatusText.Text = "脱敏诊断摘要已导出。";
        }
        catch (Exception exception) when (exception is IOException
            or InvalidOperationException
            or UnauthorizedAccessException
            or FormatException)
        {
            System.Windows.MessageBox.Show(
                this,
                $"诊断摘要导出失败：{exception.Message}",
                "导出失败",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
    }

    private void OnOpenLogFolderClicked(object sender, RoutedEventArgs eventArgs)
    {
        var folder = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "DuskFlowFence",
            "Logs");
        Directory.CreateDirectory(folder);
        Process.Start(new ProcessStartInfo(folder) { UseShellExecute = true });
    }

    private async void OnCheckUpdateClicked(object sender, RoutedEventArgs eventArgs)
    {
        if (CheckUpdatesCheck.IsChecked != true)
        {
            System.Windows.MessageBox.Show(
                this,
                "更新检查已关闭。勾选允许后仍需你主动点击检查和确认下载。",
                "更新检查已关闭",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        StatusText.Text = "正在主动检查稳定版更新…";
        var check = await _runtime.UpdateService.CheckAsync().ConfigureAwait(true);
        StatusText.Text = check.Message;
        if (check.Kind != AppUpdateCheckKind.Available || check.Release is null)
        {
            System.Windows.MessageBox.Show(
                this,
                check.Message,
                "更新检查",
                MessageBoxButton.OK,
                check.Kind == AppUpdateCheckKind.Failed
                    ? MessageBoxImage.Warning
                    : MessageBoxImage.Information);
            return;
        }

        var release = check.Release;
        var confirmation = System.Windows.MessageBox.Show(
            this,
            $"发现 {release.DisplayName}（{release.Version}）。\n\n更新不会强制。确认后，如果保护正在运行，必须先等待后台服务签名确认网络恢复，再开始下载，并校验 SHA-256、Windows Authenticode 信任和正式签名者。是否继续？",
            "确认准备更新",
            MessageBoxButton.YesNo,
            MessageBoxImage.Information,
            MessageBoxResult.No);
        if (confirmation != MessageBoxResult.Yes)
        {
            StatusText.Text = "用户取消更新，未下载。";
            return;
        }

        StatusText.Text = "正在安全恢复（如需要）并下载验证更新包…";
        var prepared = await _runtime.UpdateService.PrepareAsync(
            release,
            userConfirmed: true).ConfigureAwait(true);
        StatusText.Text = prepared.Message;
        if (!prepared.ReadyToInstall || prepared.PackagePath is null)
        {
            System.Windows.MessageBox.Show(
                this,
                prepared.Message,
                "更新未准备完成",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        var install = System.Windows.MessageBox.Show(
            this,
            $"{prepared.Message}\n\n即将再次校验文件大小、SHA-256、Windows Authenticode 信任和正式签名者，然后启动安装程序并退出 DuskFlowFence。是否继续？",
            "确认启动安装程序",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning,
            MessageBoxResult.No);
        if (install != MessageBoxResult.Yes)
        {
            StatusText.Text = "安装包已验证但未启动；更新不会强制执行。";
            return;
        }

        var inspection = await VerifiedUpdatePackageInspector.OpenVerifiedAsync(
            release,
            prepared.PackagePath).ConfigureAwait(true);
        using var packageLease = inspection.Lease;
        if (!inspection.IsVerified || packageLease is null)
        {
            StatusText.Text = "安装前完整性复核失败，未启动安装程序。";
            System.Windows.MessageBox.Show(
                this,
                $"安装包在下载后发生变化或路径不再安全（{inspection.ReasonCode}）。请删除后重新检查更新。",
                "安装包复核失败",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            return;
        }

        var authenticode = _runtime.UpdateService.VerifyPackageAuthenticode(
            packageLease.PackagePath);
        if (!authenticode.IsVerified)
        {
            StatusText.Text = "安装前签名者复核失败，未启动安装程序。";
            System.Windows.MessageBox.Show(
                this,
                $"Windows 无法确认安装包来自正式签名者（{authenticode.ReasonCode}）。请删除后重新检查更新。",
                "安装包签名复核失败",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            return;
        }

        try
        {
            using var installer = Process.Start(new ProcessStartInfo(
                packageLease.PackagePath)
            {
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = Path.GetDirectoryName(packageLease.PackagePath),
            }) ?? throw new InvalidOperationException("Windows 未能启动安装程序。");
            StatusText.Text = "安装程序已启动，DuskFlowFence 正在退出。";
            System.Windows.Application.Current.Shutdown(0);
        }
        catch (Exception exception) when (
            exception is System.ComponentModel.Win32Exception
                or InvalidOperationException)
        {
            StatusText.Text = "安装程序未启动，应用保持运行。";
            System.Windows.MessageBox.Show(
                this,
                $"安装程序未启动：{exception.Message}",
                "已取消或启动失败",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
    }

    private static string[] SplitLines(string value)
    {
        return value.Split(
                ['\r', '\n', ',', ';'],
                StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private static string JoinLines(IEnumerable<string> values) =>
        string.Join(Environment.NewLine, values);
}
