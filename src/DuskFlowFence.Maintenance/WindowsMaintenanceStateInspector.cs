using System.Collections.Immutable;
using System.Security.Cryptography;
using DuskFlowFence.Network.Abstractions.Dns;
using DuskFlowFence.Network.Windows.Wfp;
using DuskFlowFence.Recovery;
using DuskFlowFence.Recovery.Windows;
using DuskFlowFence.V2rayN.Abstractions.Supervision;

namespace DuskFlowFence.Maintenance;

internal sealed class WindowsMaintenanceStateInspector : IMaintenanceStateInspector
{
    private readonly IRecoveryJournalStore _recoveryStore;
    private readonly IDnsTransactionCheckpointStore _dnsStore;
    private readonly IProtectedFileAccessValidator _accessValidator;
    private readonly DuskFlowFenceProgramDataPaths _paths;

    internal WindowsMaintenanceStateInspector(
        IRecoveryJournalStore recoveryStore,
        IDnsTransactionCheckpointStore dnsStore,
        IProtectedFileAccessValidator accessValidator,
        DuskFlowFenceProgramDataPaths paths)
    {
        _recoveryStore = recoveryStore
            ?? throw new ArgumentNullException(nameof(recoveryStore));
        _dnsStore = dnsStore ?? throw new ArgumentNullException(nameof(dnsStore));
        _accessValidator = accessValidator
            ?? throw new ArgumentNullException(nameof(accessValidator));
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
    }

    public async ValueTask<MaintenanceInspection> InspectAsync(
        MaintenanceServiceSnapshot service,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(service);
        var findings = ImmutableArray.CreateBuilder<MaintenanceFinding>();
        if (!service.IsStopped)
        {
            findings.Add(new MaintenanceFinding(
                "service.not-stopped",
                MaintenanceFindingSeverity.Residue,
                "服务仍在运行，不能证明保护会话已经完全撤销。"));
        }

        var recoveryPresent = ProbeFilePresence(
            _paths.RecoveryJournalPath,
            "journal.probe-failed",
            findings);
        RecoveryJournal? journal = null;
        if (recoveryPresent)
        {
            try
            {
                _accessValidator.Validate(_paths.RecoveryJournalPath);
                journal = await _recoveryStore.LoadAsync(cancellationToken)
                    .ConfigureAwait(false);
                if (journal is null)
                {
                    findings.Add(Failure(
                        "journal.disappeared",
                        "恢复 journal 在检查期间消失，无法确认状态。",
                        _paths.RecoveryJournalPath));
                }
                else
                {
                    findings.Add(new MaintenanceFinding(
                        "journal.present",
                        journal.Stage == RecoveryStage.Conflict
                            ? MaintenanceFindingSeverity.Conflict
                            : MaintenanceFindingSeverity.Residue,
                        $"存在未清理恢复 journal，阶段为 {journal.Stage}。",
                        _paths.RecoveryJournalPath));
                    AddJournalResidueFindings(journal, findings);
                }
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                findings.Add(Failure(
                    "journal.validation-failed",
                    $"恢复 journal 无法通过严格校验：{exception.Message}",
                    _paths.RecoveryJournalPath));
            }
        }

        var dnsPresent = ProbeFilePresence(
            _paths.DnsCheckpointPath,
            "dns.checkpoint-probe-failed",
            findings);
        if (dnsPresent)
        {
            try
            {
                var dns = await _dnsStore.LoadAsync(cancellationToken).ConfigureAwait(false);
                if (dns is null)
                {
                    findings.Add(Failure(
                        "dns.disappeared",
                        "DNS checkpoint 在检查期间消失，无法确认状态。",
                        _paths.DnsCheckpointPath));
                }
                else
                {
                    findings.Add(new MaintenanceFinding(
                        "dns.checkpoint-present",
                        dns.Phase == DnsTransactionPhase.Conflict
                            ? MaintenanceFindingSeverity.Conflict
                            : MaintenanceFindingSeverity.Residue,
                        $"存在 DNS checkpoint，阶段为 {dns.Phase}。",
                        _paths.DnsCheckpointPath));
                }
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                findings.Add(Failure(
                    "dns.checkpoint-validation-failed",
                    $"DNS checkpoint 无法通过严格 ACL/schema 校验：{exception.Message}",
                    _paths.DnsCheckpointPath));
            }
        }

        InspectKnownSessionFiles(findings);
        InspectWfp(findings);
        return new MaintenanceInspection(
            service,
            dnsPresent,
            recoveryPresent,
            findings.ToImmutable());
    }

    private static void AddJournalResidueFindings(
        RecoveryJournal journal,
        ImmutableArray<MaintenanceFinding>.Builder findings)
    {
        var coreSessionFinding = InspectCoreShimSessionFile(journal);
        if (coreSessionFinding is not null)
        {
            findings.Add(coreSessionFinding);
        }

        foreach (var artifact in journal.Applied.ManagedArtifacts)
        {
            findings.Add(new MaintenanceFinding(
                "artifact.recorded",
                MaintenanceFindingSeverity.Residue,
                $"journal 仍记录 DuskFlowFence managed artifact（{artifact.Purpose}）。",
                artifact.Path));
        }

        foreach (var process in journal.Applied.ManagedChildProcesses)
        {
            findings.Add(new MaintenanceFinding(
                "process.recorded",
                MaintenanceFindingSeverity.Residue,
                $"journal 仍记录 helper PID {process.ProcessId}（{process.Kind}）。",
                process.ExecutablePath));
        }
    }

    internal static MaintenanceFinding? InspectCoreShimSessionFile(
        RecoveryJournal journal)
    {
        ArgumentNullException.ThrowIfNull(journal);
        var derivedSessionPath = journal.Applied.CoreBinarySwap is { } core
            ? CoreShimSessionFile.GetPath(core.CorePath)
            : null;
        if (journal.Applied.CoreShimSessionFile is { } coreShim)
        {
            var sessionPath = derivedSessionPath ?? coreShim.Path;
            if (!Path.GetFileName(sessionPath).EndsWith(
                CoreShimSessionFile.FileSuffix,
                StringComparison.OrdinalIgnoreCase))
            {
                return new MaintenanceFinding(
                    "core-shim.session-path-not-owned",
                    MaintenanceFindingSeverity.Conflict,
                    "CoreShim session 记录不是固定专用后缀，拒绝读取或删除。",
                    sessionPath);
            }

            FileAttributes attributes;
            try
            {
                attributes = File.GetAttributes(sessionPath);
            }
            catch (FileNotFoundException)
            {
                return null;
            }
            catch (DirectoryNotFoundException)
            {
                return null;
            }

            var expectedHash = coreShim.RecoverySha256;
            if ((attributes & FileAttributes.ReparsePoint) != 0
                || expectedHash is null)
            {
                return new MaintenanceFinding(
                    "core-shim.session-external-modification",
                    MaintenanceFindingSeverity.Conflict,
                    "CoreShim session 是重解析点或缺少可验证哈希；已保留。",
                    sessionPath);
            }

            using var stream = new FileStream(
                sessionPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read | FileShare.Delete);
            var currentHash = Convert.ToHexString(SHA256.HashData(stream));
            if (!string.Equals(
                currentHash,
                expectedHash,
                StringComparison.OrdinalIgnoreCase))
            {
                return new MaintenanceFinding(
                    "core-shim.session-external-modification",
                    MaintenanceFindingSeverity.Conflict,
                    "CoreShim session 当前哈希与 journal 身份不符；已保留且拒绝误报 clean。",
                    sessionPath);
            }

            return new MaintenanceFinding(
                "core-shim.session-present",
                MaintenanceFindingSeverity.Residue,
                coreShim.Stage == CoreShimSessionFileRecoveryStage.Prepared
                    ? "CoreShim session 在 Prepared 后中断，哈希可验证文件仍存在。"
                    : "CoreShim 临时 session 文件仍存在。",
                sessionPath);
        }

        if (derivedSessionPath is not null
            && FileExistsStrict(derivedSessionPath))
        {
            return new MaintenanceFinding(
                "core-shim.session-untracked",
                MaintenanceFindingSeverity.Conflict,
                "固定 CoreShim session 路径存在文件，但旧 journal 没有可验证哈希；已保留且拒绝误报 clean。",
                derivedSessionPath);
        }

        return null;
    }

    private void InspectKnownSessionFiles(
        ImmutableArray<MaintenanceFinding>.Builder findings)
    {
        try
        {
            FileAttributes attributes;
            try
            {
                attributes = File.GetAttributes(_paths.SessionDirectory);
            }
            catch (FileNotFoundException)
            {
                return;
            }
            catch (DirectoryNotFoundException)
            {
                return;
            }

            if ((attributes & FileAttributes.Directory) == 0)
            {
                findings.Add(Failure(
                    "sessions.not-directory",
                    "DuskFlowFence sessions 路径不是目录。",
                    _paths.SessionDirectory));
                return;
            }

            if ((attributes & FileAttributes.ReparsePoint) != 0)
            {
                findings.Add(Failure(
                    "sessions.reparse-point",
                    "DuskFlowFence sessions 目录是重解析点，拒绝枚举。",
                    _paths.SessionDirectory));
                return;
            }

            foreach (var path in Directory.EnumerateFiles(
                         _paths.SessionDirectory,
                         "*.json",
                         SearchOption.TopDirectoryOnly))
            {
                if (IsKnownTemporaryConfiguration(Path.GetFileName(path)))
                {
                    findings.Add(new MaintenanceFinding(
                        "session.configuration-present",
                        MaintenanceFindingSeverity.Residue,
                        "发现 DuskFlowFence 已知临时配置；没有匹配 journal/hash 时不会删除。",
                        path));
                }
            }
        }
        catch (Exception exception) when (exception is IOException
            or UnauthorizedAccessException
            or System.Security.SecurityException)
        {
            findings.Add(Failure(
                "sessions.inspection-failed",
                $"无法检查 DuskFlowFence 临时配置目录：{exception.Message}",
                _paths.SessionDirectory));
        }
    }

    private static void InspectWfp(
        ImmutableArray<MaintenanceFinding>.Builder findings)
    {
        try
        {
            var wfp = WindowsWfpFilterInspector.InspectOwnedObjects();
            if (!wfp.IsClean)
            {
                findings.Add(new MaintenanceFinding(
                    "wfp.owned-objects-present",
                    MaintenanceFindingSeverity.Residue,
                    $"仍存在 DuskFlowFence WFP 对象：provider={wfp.ProviderPresent}, "
                    + $"sublayer={wfp.SubLayerPresent}, filters="
                    + string.Join(",", wfp.FilterIds)));
            }
        }
        catch (Exception exception)
        {
            findings.Add(Failure(
                "wfp.inspection-failed",
                $"WFP 所有权检查失败，不能报告 clean：{exception.Message}"));
        }
    }

    private static bool IsKnownTemporaryConfiguration(string fileName)
    {
        return (fileName.StartsWith("session-", StringComparison.OrdinalIgnoreCase)
                && (fileName.EndsWith("-dns.json", StringComparison.OrdinalIgnoreCase)
                    || fileName.EndsWith("-relay.json", StringComparison.OrdinalIgnoreCase)))
            || fileName.StartsWith("core-", StringComparison.OrdinalIgnoreCase);
    }

    private static bool ProbeFilePresence(
        string path,
        string failureCode,
        ImmutableArray<MaintenanceFinding>.Builder findings)
    {
        try
        {
            _ = File.GetAttributes(path);
            return true;
        }
        catch (FileNotFoundException)
        {
            return false;
        }
        catch (DirectoryNotFoundException)
        {
            return false;
        }
        catch (Exception exception) when (exception is IOException
            or UnauthorizedAccessException
            or System.Security.SecurityException)
        {
            findings.Add(Failure(
                failureCode,
                $"无法确认受管文件是否存在，不能报告 clean：{exception.Message}",
                path));
            return false;
        }
    }

    private static bool FileExistsStrict(string path)
    {
        try
        {
            _ = File.GetAttributes(path);
            return true;
        }
        catch (FileNotFoundException)
        {
            return false;
        }
        catch (DirectoryNotFoundException)
        {
            return false;
        }
    }

    private static MaintenanceFinding Failure(
        string code,
        string message,
        string? path = null) =>
        new(code, MaintenanceFindingSeverity.Failure, message, path);
}
