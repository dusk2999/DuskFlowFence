using System.Collections.Immutable;
using DuskFlowFence.Recovery;
using DuskFlowFence.Recovery.Windows;
using DuskFlowFence.V2rayN.Abstractions.Supervision;

namespace DuskFlowFence.Maintenance;

internal sealed class WindowsOfflineRuntimeCheckpointStore :
    IOfflineRuntimeCheckpointStore
{
    private readonly IRecoveryJournalStore _store;
    private readonly IProtectedFileAccessValidator _accessValidator;
    private readonly string _journalPath;
    private RecoveryJournal? _journal;

    internal WindowsOfflineRuntimeCheckpointStore(
        IRecoveryJournalStore store,
        IProtectedFileAccessValidator accessValidator,
        string journalPath)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _accessValidator = accessValidator
            ?? throw new ArgumentNullException(nameof(accessValidator));
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);
        _journalPath = Path.GetFullPath(journalPath);
    }

    public async ValueTask<OfflineRuntimeRecoveryPlan> LoadAsync(
        CancellationToken cancellationToken = default)
    {
        try
        {
            _ = File.GetAttributes(_journalPath);
        }
        catch (FileNotFoundException)
        {
            _journal = null;
            return EmptyPlan();
        }
        catch (DirectoryNotFoundException)
        {
            _journal = null;
            return EmptyPlan();
        }

        // Reuse the same strict System+Administrators, non-inherited ACL
        // validator as the DNS checkpoint before trusting cleanup paths/PIDs.
        _accessValidator.Validate(_journalPath);
        _journal = await _store.LoadAsync(cancellationToken).ConfigureAwait(false)
            ?? throw new RecoveryJournalException(
                "The recovery journal disappeared during offline recovery.");

        var preflight = ImmutableArray.CreateBuilder<MaintenanceFinding>();
        var processes = ImmutableArray.CreateBuilder<RecordedProcessIdentity>();
        foreach (var process in _journal.Applied.ManagedChildProcesses)
        {
            if (!Enum.TryParse<RecordedProcessKind>(
                    process.Kind,
                    ignoreCase: false,
                    out var kind))
            {
                preflight.Add(new MaintenanceFinding(
                    "process.kind-unknown",
                    MaintenanceFindingSeverity.Conflict,
                    "journal 包含未知 helper 类型，拒绝按 PID 终止。",
                    process.ExecutablePath));
                continue;
            }

            processes.Add(new RecordedProcessIdentity(
                process.ProcessId,
                kind,
                process.ExecutablePath,
                process.ExecutableSha256,
                process.StartedAtUtc));
        }

        var completePids = _journal.Applied.ManagedChildProcesses
            .Select(static process => process.ProcessId)
            .ToHashSet();
        foreach (var pid in _journal.Applied.ChildProcessIds)
        {
            if (!completePids.Contains(pid))
            {
                preflight.Add(new MaintenanceFinding(
                    "process.pid-only-record",
                    MaintenanceFindingSeverity.Conflict,
                    $"PID {pid} 缺少映像路径、哈希和启动时间；已保留且不会终止。"));
            }
        }

        var artifacts = ImmutableArray.CreateBuilder<ManagedHashArtifact>();
        foreach (var artifact in _journal.Applied.ManagedArtifacts)
        {
            if (!TryMapPurpose(artifact.Purpose, out var kind))
            {
                preflight.Add(new MaintenanceFinding(
                    "artifact.purpose-unknown",
                    MaintenanceFindingSeverity.Conflict,
                    "journal 包含未知 managed artifact purpose，已保留。",
                    artifact.Path));
                continue;
            }

            artifacts.Add(new ManagedHashArtifact(
                artifact.Path,
                artifact.Sha256,
                kind));
        }

        var core = _journal.Applied.CoreBinarySwap is { } coreState
            ? new CoreSwapRecoveryRecord(
                coreState.TransactionId,
                coreState.CoreKind,
                coreState.V2rayNVersion,
                coreState.CorePath,
                coreState.BackupPath,
                coreState.BaselineSha256,
                coreState.AppliedSha256,
                coreState.Stage,
                coreState.WrittenAtUtc,
                coreState.CurrentSha256)
            : null;
        ManagedHashArtifact? session = null;
        if (_journal.Applied.CoreShimSessionFile is { } sessionState)
        {
            var restoreHash = sessionState.RecoverySha256
                ?? throw new RecoveryJournalException(
                    "The CoreShim session recovery hash is missing.");
            var sessionPath = core is null
                ? sessionState.Path
                : CoreShimSessionFile.GetPath(core.CorePath);
            session = new ManagedHashArtifact(
                sessionPath,
                restoreHash,
                ManagedArtifactKind.CoreShimSessionFile);
        }
        else if (core is not null)
        {
            var derivedPath = CoreShimSessionFile.GetPath(core.CorePath);
            if (FileExistsStrict(derivedPath))
            {
                preflight.Add(new MaintenanceFinding(
                    "core-shim.session-untracked",
                    MaintenanceFindingSeverity.Conflict,
                    "固定 CoreShim session 路径存在文件，但旧 journal 没有可信哈希；已保留且拒绝误报 clean。",
                    derivedPath));
            }
        }

        return new OfflineRuntimeRecoveryPlan(
            JournalPresent: true,
            preflight.ToImmutable(),
            _journal.Applied.WfpFilterIds,
            processes.ToImmutable(),
            core,
            session,
            artifacts.ToImmutable());
    }

    public async ValueTask MarkRecoveringAsync(
        CancellationToken cancellationToken = default)
    {
        if (_journal is null
            || _journal.Stage is RecoveryStage.Recovering or RecoveryStage.Restored)
        {
            return;
        }

        _journal = await _store.AppendEventAsync(
            _journal.TransactionId,
            _journal.Revision,
            RecoveryEventKind.StageChanged,
            RecoveryStage.Recovering,
            "maintenance-offline-recovering",
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask PersistCoreSwapAsync(
        CoreSwapRecoveryRecord record,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        var journal = RequireJournal();
        var applied = journal.Applied with
        {
            CoreBinarySwap = new CoreBinarySwapRecoveryState(
                record.TransactionId,
                record.CoreKind,
                record.V2rayNVersion,
                record.CorePath,
                record.BackupPath,
                record.BaselineSha256,
                record.AppliedSha256,
                record.Stage,
                record.WrittenAtUtc,
                record.CurrentSha256),
        };
        _journal = await _store.AppendEventAsync(
            journal.TransactionId,
            journal.Revision,
            RecoveryEventKind.RestoreActionCompleted,
            journal.Stage,
            "maintenance-core-record-updated",
            applied,
            cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask MarkConflictAsync(
        string code,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        if (_journal is null || _journal.Stage == RecoveryStage.Restored)
        {
            return;
        }

        _journal = await _store.AppendEventAsync(
            _journal.TransactionId,
            _journal.Revision,
            RecoveryEventKind.RestoreConflictDetected,
            RecoveryStage.Conflict,
            code.Length <= 128 ? code : code[..128],
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask MarkRestoredAndDeleteAsync(
        CancellationToken cancellationToken = default)
    {
        var journal = RequireJournal();
        if (journal.Stage != RecoveryStage.Restored)
        {
            journal = await _store.AppendEventAsync(
                journal.TransactionId,
                journal.Revision,
                RecoveryEventKind.StageChanged,
                RecoveryStage.Restored,
                "maintenance-offline-restored",
                cancellationToken: cancellationToken).ConfigureAwait(false);
            _journal = journal;
        }

        await _store.DeleteRestoredAsync(
            journal.TransactionId,
            journal.Revision,
            cancellationToken).ConfigureAwait(false);
        _journal = null;
    }

    private RecoveryJournal RequireJournal()
    {
        return _journal
            ?? throw new InvalidOperationException(
                "A recovery journal has not been loaded.");
    }

    private static OfflineRuntimeRecoveryPlan EmptyPlan() => new(
        JournalPresent: false,
        PreflightFindings: [],
        RecordedWfpFilterIds: [],
        Processes: [],
        CoreSwap: null,
        CoreShimSession: null,
        ManagedArtifacts: []);

    private static bool TryMapPurpose(
        string purpose,
        out ManagedArtifactKind kind)
    {
        kind = purpose switch
        {
            "dns-broker-session-configuration" =>
                ManagedArtifactKind.DnsBrokerSessionConfiguration,
            "direct-relay-session-configuration" =>
                ManagedArtifactKind.DirectRelaySessionConfiguration,
            "v2rayn-patched-runtime-configuration" =>
                ManagedArtifactKind.V2rayNPatchedRuntimeConfiguration,
            _ => default,
        };
        return purpose is "dns-broker-session-configuration"
            or "direct-relay-session-configuration"
            or "v2rayn-patched-runtime-configuration";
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
}
