using System.Collections.Immutable;
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using DuskFlowFence.Domain;
using DuskFlowFence.Network.Abstractions;
using DuskFlowFence.Recovery;
using DuskFlowFence.Service.Coordination;
using DuskFlowFence.Service.Observation;
using DuskFlowFence.V2rayN.Abstractions.Supervision;

namespace DuskFlowFence.Service.Runtime;

public interface IV2rayNRuntimeInspector
{
    ValueTask<V2rayNRuntimeObservation> InspectAsync(
        NetworkInventorySnapshot inventory,
        CancellationToken cancellationToken = default);
}

public sealed class WindowsProtectionFactsSource : IProtectionFactsSource
{
    private readonly INetworkInventory _inventory;
    private readonly INetworkHealthMonitor _healthMonitor;
    private readonly NetworkFactMapper _mapper;
    private readonly IV2rayNRuntimeInspector _v2rayNInspector;
    private readonly IProxyNodeHealthProbe _nodeHealthProbe;
    private readonly IServiceSettings _settings;
    private readonly RuntimeStateStore _runtimeState;
    private readonly TimeProvider _timeProvider;

    public WindowsProtectionFactsSource(
        INetworkInventory inventory,
        INetworkHealthMonitor healthMonitor,
        NetworkFactMapper mapper,
        IV2rayNRuntimeInspector v2rayNInspector,
        IProxyNodeHealthProbe nodeHealthProbe,
        IServiceSettings settings,
        RuntimeStateStore runtimeState,
        TimeProvider timeProvider)
    {
        _inventory = inventory ?? throw new ArgumentNullException(nameof(inventory));
        _healthMonitor = healthMonitor
            ?? throw new ArgumentNullException(nameof(healthMonitor));
        _mapper = mapper ?? throw new ArgumentNullException(nameof(mapper));
        _v2rayNInspector = v2rayNInspector
            ?? throw new ArgumentNullException(nameof(v2rayNInspector));
        _nodeHealthProbe = nodeHealthProbe
            ?? throw new ArgumentNullException(nameof(nodeHealthProbe));
        _settings = settings ?? throw new ArgumentNullException(nameof(settings));
        _runtimeState = runtimeState
            ?? throw new ArgumentNullException(nameof(runtimeState));
        _timeProvider = timeProvider
            ?? throw new ArgumentNullException(nameof(timeProvider));
    }

    public async ValueTask<ProtectionFacts> CaptureAsync(
        long generation,
        bool protectionSessionRequested,
        CancellationToken cancellationToken)
    {
        var settings = _settings.Current;
        var inventory = await _inventory.CaptureAsync(cancellationToken)
            .ConfigureAwait(false);
        var v2rayN = await _v2rayNInspector.InspectAsync(inventory, cancellationToken)
            .ConfigureAwait(false);
        v2rayN = await V2rayNObservationStabilizer.WaitForStableAsync(
            v2rayN,
            async token =>
            {
                inventory = await _inventory.CaptureAsync(token).ConfigureAwait(false);
                return await _v2rayNInspector.InspectAsync(inventory, token)
                    .ConfigureAwait(false);
            },
            _timeProvider,
            maximumRetries: 6,
            retryDelay: TimeSpan.FromSeconds(1),
            cancellationToken).ConfigureAwait(false);
        var health = await _healthMonitor.MeasureAsync(inventory, cancellationToken)
            .ConfigureAwait(false);
        var networkFacts = _mapper.Map(inventory, health);
        var classifierOptions = new InterfaceClassifierOptions(
            settings.Settings.CampusSsids);
        var classification = InterfaceClassifier.Classify(
            networkFacts,
            classifierOptions);
        var safety = _runtimeState.GetSafetyState(classification.RoleSignature);
        // Never manufacture a proxy connection before the arming guard and
        // supervised core are verified. The executor performs the first active
        // probe while fail-closed guards are installed; later observations may
        // then refresh node health under the same verified topology.
        if (safety.Verified && v2rayN.Status == V2rayNRuntimeStatus.Ready)
        {
            var mobile = classification.SelectedMobileInterface is { } selected
                ? inventory.FindByGuid(selected.Id.InterfaceGuid)
                : null;
            var nodeProbe = await _nodeHealthProbe.ProbeAsync(
                v2rayN,
                mobile,
                cancellationToken).ConfigureAwait(false);
            v2rayN = v2rayN with
            {
                NodeHealth = nodeProbe.Health,
                ReasonCode = nodeProbe.ReasonCode,
            };
        }
        var observedAt = DateTimeOffset.UtcNow;
        _runtimeState.SetObservation(new RuntimeObservation(
            inventory,
            networkFacts,
            v2rayN,
            classification.RoleSignature,
            observedAt));
        safety = _runtimeState.GetSafetyState(classification.RoleSignature);
        var conflicts = ImmutableArray.CreateBuilder<PolicyConflict>();
        if (_runtimeState.RecoveryConflictCode is { } recoveryConflict)
        {
            conflicts.Add(new PolicyConflict(
                ConflictKind.RecoveryFailure,
                recoveryConflict));
        }

        return new ProtectionFacts(
            generation,
            observedAt,
            protectionSessionRequested,
            _runtimeState.RecoveryStatus,
            safety.Verified,
            safety.RequiresArming,
            v2rayN.Status,
            v2rayN.NodeHealth,
            networkFacts,
            conflicts.ToImmutable(),
            RuntimeConfigurationFingerprint.Create(
                settings.Revision,
                v2rayN,
                classification));
    }
}

[SupportedOSPlatform("windows")]
public sealed class WindowsV2rayNRuntimeInspector : IV2rayNRuntimeInspector
{
    private readonly IServiceSettings _settings;
    private readonly IRecoveryJournalStore _journalStore;

    public WindowsV2rayNRuntimeInspector(
        IServiceSettings settings,
        IRecoveryJournalStore journalStore)
    {
        _settings = settings ?? throw new ArgumentNullException(nameof(settings));
        _journalStore = journalStore
            ?? throw new ArgumentNullException(nameof(journalStore));
    }

    public async ValueTask<V2rayNRuntimeObservation> InspectAsync(
        NetworkInventorySnapshot inventory,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(inventory);
        cancellationToken.ThrowIfCancellationRequested();
        var configured = _settings.Current.Settings.V2rayNPath;
        var ambiguousV2rayN = false;
        var candidate = ResolveConfiguredExecutable(configured)
            ?? FindSingleRunningExecutable("v2rayN", out ambiguousV2rayN);
        if (ambiguousV2rayN)
        {
            return new V2rayNRuntimeObservation
            {
                Status = V2rayNRuntimeStatus.Unknown,
                ReasonCode = "v2rayn.multiple-installations-running",
            };
        }

        if (candidate is null || !File.Exists(candidate))
        {
            return new V2rayNRuntimeObservation
            {
                Status = V2rayNRuntimeStatus.NotRunning,
                ReasonCode = "v2rayn.not-running",
            };
        }

        var running = Process.GetProcessesByName("v2rayN")
            .Any(process => IsProcessAtPath(process, candidate));
        if (!running)
        {
            return new V2rayNRuntimeObservation
            {
                Status = V2rayNRuntimeStatus.NotRunning,
                ExecutablePath = candidate,
                FileVersion = GetVersion(candidate),
                ReasonCode = "v2rayn.not-running",
            };
        }

        var version = GetVersion(candidate);
        if (!V2rayN7234Compatibility.IsSupportedFileVersion(version))
        {
            return new V2rayNRuntimeObservation
            {
                Status = V2rayNRuntimeStatus.UnsupportedVersion,
                ExecutablePath = candidate,
                FileVersion = version,
                ReasonCode = "v2rayn.version-not-allowlisted",
            };
        }

        var tunEnabled = inventory.Interfaces.Any(static item =>
            item.LinkState == NetworkLinkState.Up
            && (Contains(item, "singbox_tun")
                || Contains(item, "sing-box tun")
                || Contains(item, "xray_tun")));
        if (!tunEnabled)
        {
            return new V2rayNRuntimeObservation
            {
                Status = V2rayNRuntimeStatus.TunDisabled,
                ExecutablePath = candidate,
                FileVersion = version,
                TunEnabled = false,
                ReasonCode = "v2rayn.tun-not-observed",
            };
        }

        var root = Path.GetDirectoryName(candidate)!;
        RecoveryJournal? journal;
        try
        {
            journal = await _journalStore.LoadAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (RecoveryJournalException)
        {
            return new V2rayNRuntimeObservation
            {
                Status = V2rayNRuntimeStatus.Unknown,
                ExecutablePath = candidate,
                FileVersion = version,
                TunEnabled = true,
                NodeHealth = ProxyNodeHealth.Unknown,
                ReasonCode = "v2rayn.recovery-journal-unreadable",
            };
        }

        var expected = CreateExpectedSupervisedCore(journal?.Applied.CoreBinarySwap);
        var selection = V2rayNCoreProcessSelector.Select(
            FindCoreProcesses(root),
            expected);
        if (selection.State != V2rayNCoreSelectionState.Ready)
        {
            return new V2rayNRuntimeObservation
            {
                Status = selection.State == V2rayNCoreSelectionState.UnsupportedTopology
                    ? V2rayNRuntimeStatus.UnsupportedTopology
                    : V2rayNRuntimeStatus.ConfigurationChanging,
                ExecutablePath = candidate,
                FileVersion = version,
                TunEnabled = true,
                NodeHealth = selection.State == V2rayNCoreSelectionState.UnsupportedTopology
                    ? ProxyNodeHealth.Unhealthy
                    : ProxyNodeHealth.Unknown,
                ReasonCode = selection.State == V2rayNCoreSelectionState.UnsupportedTopology
                    ? "v2rayn.multiple-active-cores"
                    : "v2rayn.core-reloading",
            };
        }

        var core = selection.Core!;
        return new V2rayNRuntimeObservation
        {
            Status = V2rayNRuntimeStatus.Ready,
            ExecutablePath = candidate,
            FileVersion = version,
            CoreKind = core.Kind,
            CoreExecutablePath = core.Path,
            CoreProcessId = core.ProcessId,
            TunEnabled = true,
            NodeHealth = ProxyNodeHealth.Unknown,
            ReasonCode = "v2rayn.node-health-not-probed",
        };
    }

    private static string? ResolveConfiguredExecutable(string? configured)
    {
        if (string.IsNullOrWhiteSpace(configured))
        {
            return null;
        }

        try
        {
            var full = Path.GetFullPath(configured);
            if (Directory.Exists(full))
            {
                full = Path.Combine(full, "v2rayN.exe");
            }

            return string.Equals(
                    Path.GetFileName(full),
                    "v2rayN.exe",
                    StringComparison.OrdinalIgnoreCase)
                && File.Exists(full)
                && (File.GetAttributes(full) & FileAttributes.ReparsePoint) == 0
                    ? full
                    : null;
        }
        catch (Exception exception) when (
            exception is ArgumentException
                or IOException
                or NotSupportedException
                or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static string? FindSingleRunningExecutable(
        string processName,
        out bool ambiguous)
    {
        var paths = Process.GetProcessesByName(processName)
            .Select(TryGetProcessPath)
            .Where(static path => path is not null)
            .Select(static path => path!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        ambiguous = paths.Length > 1;
        return paths.Length == 1 ? paths[0] : null;
    }

    private static List<V2rayNCoreProcessCandidate> FindCoreProcesses(
        string v2rayNRoot)
    {
        var result = new List<V2rayNCoreProcessCandidate>();
        var parents = WindowsProcessParentSnapshot.Capture();
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                var path = TryGetProcessPath(process);
                if (path is null || !IsUnderDirectory(path, v2rayNRoot))
                {
                    continue;
                }

                var fileName = Path.GetFileName(path);
                var kind = fileName.StartsWith("xray", StringComparison.OrdinalIgnoreCase)
                    ? "Xray"
                    : fileName.StartsWith("sing-box", StringComparison.OrdinalIgnoreCase)
                        || fileName.StartsWith("sing_box", StringComparison.OrdinalIgnoreCase)
                            ? "SingBox"
                            : null;
                if (kind is not null)
                {
                    result.Add(new V2rayNCoreProcessCandidate(
                        kind,
                        path,
                        process.Id,
                        parents.GetValueOrDefault(process.Id),
                        TryHashFile(path)));
                }
            }
        }

        return result;
    }

    private static ExpectedSupervisedCore? CreateExpectedSupervisedCore(
        CoreBinarySwapRecoveryState? state)
    {
        if (state is null
            || string.Equals(state.Stage, "Restored", StringComparison.Ordinal)
            || string.Equals(state.Stage, "RolledBack", StringComparison.Ordinal))
        {
            return null;
        }

        return new ExpectedSupervisedCore(
            state.CoreKind,
            state.CorePath,
            state.BackupPath,
            state.AppliedSha256,
            state.BaselineSha256);
    }

    private static string? TryHashFile(string path)
    {
        try
        {
            using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                64 * 1024,
                FileOptions.SequentialScan);
            return Convert.ToHexString(SHA256.HashData(stream));
        }
        catch (Exception exception) when (
            exception is IOException
                or UnauthorizedAccessException
                or System.Security.SecurityException)
        {
            return null;
        }
    }

    private static bool IsProcessAtPath(Process process, string expectedPath)
    {
        using (process)
        {
            var actual = TryGetProcessPath(process);
            return actual is not null
                && string.Equals(
                    Path.GetFullPath(actual),
                    Path.GetFullPath(expectedPath),
                    StringComparison.OrdinalIgnoreCase);
        }
    }

    private static string? TryGetProcessPath(Process process)
    {
        try
        {
            return process.MainModule?.FileName;
        }
        catch (Exception exception) when (
            exception is InvalidOperationException
                or System.ComponentModel.Win32Exception
                or NotSupportedException)
        {
            return null;
        }
    }

    private static string? GetVersion(string path)
    {
        var info = FileVersionInfo.GetVersionInfo(path);
        return info.FileMajorPart < 0
            ? null
            : $"{info.FileMajorPart}.{info.FileMinorPart}.{info.FileBuildPart}.{info.FilePrivatePart}";
    }

    private static bool Contains(NetworkInterfaceSnapshot item, string marker)
    {
        return item.FriendlyName.Contains(marker, StringComparison.OrdinalIgnoreCase)
            || item.Description.Contains(marker, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsUnderDirectory(string path, string directory)
    {
        var relative = Path.GetRelativePath(
            Path.GetFullPath(directory),
            Path.GetFullPath(path));
        return !relative.Equals("..", StringComparison.Ordinal)
            && !relative.StartsWith(
                string.Concat("..", Path.DirectorySeparatorChar),
                StringComparison.Ordinal)
            && !Path.IsPathFullyQualified(relative);
    }

}
