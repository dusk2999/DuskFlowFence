using System.Diagnostics;
using System.Net;
using System.Runtime.Versioning;
using System.Security.Principal;
using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;
using DuskFlowFence.Recovery;
using DuskFlowFence.V2rayN.Abstractions;
using DuskFlowFence.V2rayN.Abstractions.Supervision;
using DuskFlowFence.V2rayN.V7.Supervision;

namespace DuskFlowFence.Service.Runtime;

public delegate ValueTask<CoreSwapJournalReceipt> PersistCoreRecoveryCallback(
    CoreBinarySwapJournalRecord record,
    CancellationToken cancellationToken);

public delegate ValueTask PersistManagedArtifactCallback(
    ManagedArtifact artifact,
    CancellationToken cancellationToken);

public delegate ValueTask PersistCoreSessionCallback(
    CoreShimSessionFileJournalRecord record,
    CancellationToken cancellationToken);

public delegate ValueTask<ArmingGuardReceipt> ConfirmSupervisedCoreGuardCallback(
    string shimPath,
    string actualCorePath,
    long generation,
    CancellationToken cancellationToken);

public sealed record CoreSupervisionConfigureRequest(
    PolicySnapshot Snapshot,
    RuntimeObservation Observation,
    RuntimeConfigurationPlan Configuration,
    DuskFlowFenceSettings Settings,
    Guid RecoveryTransactionId,
    string CoreShimPath,
    string PatchedConfigurationDirectory,
    SecurityIdentifier CoreUserSid,
    ArmingGuardReceipt InitialGuardReceipt,
    ConfirmSupervisedCoreGuardCallback ConfirmSupervisedCoreGuard);

public sealed record CoreRecoveryResult(bool Restored, string ReasonCode);

public interface IV2rayNCoreSupervisor : IAsyncDisposable
{
    ValueTask ConfigureAsync(
        CoreSupervisionConfigureRequest request,
        PersistCoreRecoveryCallback persistCore,
        PersistCoreSessionCallback persistSession,
        PersistManagedArtifactCallback persistArtifact,
        CancellationToken cancellationToken = default);

    ValueTask<bool> VerifyApprovedLaunchAsync(
        long generation,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);

    ValueTask EmergencyStopAsync(
        IReadOnlyCollection<string> approvedExecutablePaths,
        CancellationToken cancellationToken = default);

    ValueTask<CoreRecoveryResult> RestoreAsync(
        AppliedProtectionState applied,
        PersistCoreRecoveryCallback persistCore,
        CancellationToken cancellationToken = default);
}

[SupportedOSPlatform("windows")]
public sealed partial class WindowsV2rayNCoreSupervisor : IV2rayNCoreSupervisor
{
    private readonly object _gate = new();
    private readonly IV2rayNConfigAdapter _adapter;
    private readonly ILogger<WindowsV2rayNCoreSupervisor> _logger;
    private CancellationTokenSource? _approvalCancellation;
    private Task? _approvalTask;
    private CoreShimSessionSettings? _sessionSettings;
    private CoreShimSessionFileReceipt? _sessionReceipt;
    private CoreBinarySwapJournalRecord? _coreRecord;
    private TaskCompletionSource<long> _approvedGeneration = new(
        TaskCreationOptions.RunContinuationsAsynchronously);

    public WindowsV2rayNCoreSupervisor(
        IV2rayNConfigAdapter adapter,
        ILogger<WindowsV2rayNCoreSupervisor> logger)
    {
        _adapter = adapter ?? throw new ArgumentNullException(nameof(adapter));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async ValueTask ConfigureAsync(
        CoreSupervisionConfigureRequest request,
        PersistCoreRecoveryCallback persistCore,
        PersistCoreSessionCallback persistSession,
        PersistManagedArtifactCallback persistArtifact,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(persistCore);
        ArgumentNullException.ThrowIfNull(persistSession);
        ArgumentNullException.ThrowIfNull(persistArtifact);
        var observation = request.Observation.V2rayN;
        var observedCorePath = observation.CoreExecutablePath
            ?? throw new CoreSupervisionException(
                "core_path_missing",
                "The observed v2rayN core path is unavailable.");
        var corePath = _coreRecord?.CorePath ?? observedCorePath;
        var coreKind = _coreRecord?.CoreKind ?? ParseCoreKind(observation.CoreKind);
        var v2rayNVersion = observation.FileVersion
            ?? throw new CoreSupervisionException(
                "v2rayn_version_missing",
                "The observed v2rayN version is unavailable.");
        V2rayN7234Compatibility.RequireCanonicalVersion(NormalizeVersion(v2rayNVersion));

        await StopApprovalLoopAsync().ConfigureAwait(false);
        if (_sessionReceipt is not null)
        {
            var removed = await CoreShimSessionFileWriter.RestoreAsync(
                _sessionReceipt,
                cancellationToken).ConfigureAwait(false);
            if (removed == CoreShimSessionFileRestoreStatus.ExternalModificationConflict)
            {
                throw new CoreBinarySwapConflictException(
                    "The previous CoreShim session file changed externally.");
            }

            _sessionReceipt = null;
        }

        var actualCorePath = _coreRecord?.BackupPath;
        if (_coreRecord is null)
        {
            TerminateProcessesAtPath(corePath);
            var baselineHash = await CoreFileHash.Sha256Async(corePath, cancellationToken)
                .ConfigureAwait(false);
            var shimHash = await CoreFileHash.Sha256Async(
                request.CoreShimPath,
                cancellationToken).ConfigureAwait(false);
            var backupPath = Path.Combine(
                Path.GetDirectoryName(corePath)!,
                $"{Path.GetFileNameWithoutExtension(corePath)}.duskflowfence-original-{request.RecoveryTransactionId:N}.exe");
            var plan = new CoreBinarySwapPlan(
                request.RecoveryTransactionId,
                coreKind,
                NormalizeVersion(v2rayNVersion),
                corePath,
                request.CoreShimPath,
                backupPath,
                baselineHash,
                shimHash,
                request.Snapshot.Generation);
            var applied = await CoreBinarySwapTransaction.ApplyAsync(
                plan,
                (generation, token) => ValueTask.FromResult(
                    request.InitialGuardReceipt.Generation == generation
                        ? request.InitialGuardReceipt
                        : new ArmingGuardReceipt(
                            generation,
                            Confirmed: false,
                            DateTimeOffset.UtcNow)),
                (record, token) => persistCore(record, token),
                cancellationToken).ConfigureAwait(false);
            _coreRecord = applied.JournalRecord;
            actualCorePath = applied.JournalRecord.BackupPath;
        }

        var bothPathsGuard = await request.ConfirmSupervisedCoreGuard(
            corePath,
            actualCorePath!,
            request.Snapshot.Generation,
            cancellationToken).ConfigureAwait(false);
        if (!bothPathsGuard.Confirmed
            || bothPathsGuard.Generation != request.Snapshot.Generation)
        {
            throw new CoreSupervisionException(
                "supervised_core_guard_not_confirmed",
                "The WFP guard for both CoreShim and the actual core was not confirmed.");
        }

        using var session = CoreShimSessionSettings.CreateFresh(
            request.Snapshot.Generation,
            coreKind);
        var receipt = await CoreShimSessionFileTransaction.CreateAsync(
            corePath,
            session,
            request.CoreUserSid,
            (record, token) => persistSession(record, token),
            cancellationToken).ConfigureAwait(false);
        _sessionSettings = new CoreShimSessionSettings(
            session.PipeName,
            session.SessionKey,
            session.Generation,
            session.V2rayNVersion,
            session.CoreKind);
        _sessionReceipt = receipt;
        var approvalRequest = new ApprovalLoopContext(
            request,
            actualCorePath!,
            await CoreFileHash.Sha256Async(actualCorePath!, cancellationToken)
                .ConfigureAwait(false),
            persistArtifact);
        StartApprovalLoop(corePath, request.CoreUserSid, approvalRequest);
        TerminateProcessesAtPath(corePath);
        TerminateProcessesAtPath(actualCorePath!);
    }

    public async ValueTask<bool> VerifyApprovedLaunchAsync(
        long generation,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        if (timeout <= TimeSpan.Zero || timeout > TimeSpan.FromMinutes(1))
        {
            throw new ArgumentOutOfRangeException(nameof(timeout));
        }

        Task<long> task;
        lock (_gate)
        {
            task = _approvedGeneration.Task;
        }

        try
        {
            var approved = await task.WaitAsync(timeout, cancellationToken)
                .ConfigureAwait(false);
            return approved == generation;
        }
        catch (TimeoutException)
        {
            return false;
        }
    }

    public async ValueTask EmergencyStopAsync(
        IReadOnlyCollection<string> approvedExecutablePaths,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(approvedExecutablePaths);
        cancellationToken.ThrowIfCancellationRequested();

        var paths = approvedExecutablePaths
            .Concat(_coreRecord is null
                ? []
                : [_coreRecord.CorePath, _coreRecord.BackupPath])
            .ToArray();
        // Closing the authenticated approval pipe first prevents v2rayN from
        // relaunching an approved real core after the currently running instances
        // have been terminated. Session/journal files remain untouched for recovery.
        // A faulted approval task must not skip any independent path termination.
        await EmergencyCoreStopSequence.RunAsync(
            StopApprovalLoopAsync,
            paths,
            StrictTerminateProcessesAtPathAsync,
            cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask<CoreRecoveryResult> RestoreAsync(
        AppliedProtectionState applied,
        PersistCoreRecoveryCallback persistCore,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(applied);
        ArgumentNullException.ThrowIfNull(persistCore);
        await StopApprovalLoopAsync().ConfigureAwait(false);
        var sessionState = applied.CoreShimSessionFile;
        if (sessionState is not null)
        {
            var sessionHash = sessionState.RecoverySha256;
            if (!CoreFileHash.IsSha256(sessionHash))
            {
                return new CoreRecoveryResult(
                    false,
                    "recovery.core-session-record-invalid");
            }

            var sessionPath = applied.CoreBinarySwap is { } swap
                ? CoreShimSessionFile.GetPath(swap.CorePath)
                : sessionState.Path;
            var status = await CoreShimSessionFileWriter.RestoreAsync(
                new CoreShimSessionFileReceipt(
                    sessionPath,
                    sessionHash!,
                    sessionState.Generation),
                cancellationToken).ConfigureAwait(false);
            if (status == CoreShimSessionFileRestoreStatus.ExternalModificationConflict)
            {
                return new CoreRecoveryResult(false, "recovery.core-session-conflict");
            }
        }
        else if (applied.CoreBinarySwap is { } swap
            && SessionFileExists(CoreShimSessionFile.GetPath(swap.CorePath)))
        {
            // Legacy create-before-journal crashes have no trustworthy hash.
            // The fixed adjacent path is residue, but deleting it would risk
            // destroying a third-party replacement.
            return new CoreRecoveryResult(
                false,
                "recovery.core-session-untracked-conflict");
        }

        if (applied.CoreBinarySwap is not { } coreState)
        {
            return new CoreRecoveryResult(true, "recovery.core-not-modified");
        }

        CoreBinarySwapStage stage;
        SupervisedCoreKind kind;
        if (!Enum.TryParse(coreState.Stage, ignoreCase: false, out stage)
            || !Enum.TryParse(coreState.CoreKind, ignoreCase: false, out kind))
        {
            return new CoreRecoveryResult(false, "recovery.core-record-invalid");
        }

        var record = new CoreBinarySwapJournalRecord(
            coreState.TransactionId,
            kind,
            coreState.V2rayNVersion,
            coreState.CorePath,
            coreState.BackupPath,
            coreState.BaselineSha256,
            coreState.AppliedSha256,
            stage,
            coreState.WrittenAtUtc,
            coreState.CurrentSha256);
        TerminateProcessesAtPath(record.CorePath);
        TerminateProcessesAtPath(record.BackupPath);
        var result = await CoreBinarySwapTransaction.RestoreAsync(
            record,
            (updated, token) => persistCore(updated, token),
            cancellationToken).ConfigureAwait(false);
        return result.Status is CoreBinaryRestoreStatus.Restored
            or CoreBinaryRestoreStatus.AlreadyBaseline
            ? new CoreRecoveryResult(true, "recovery.core-restored")
            : new CoreRecoveryResult(false, $"recovery.core-{result.Status}");
    }

    public async ValueTask DisposeAsync()
    {
        await StopApprovalLoopAsync().ConfigureAwait(false);
    }

    private void StartApprovalLoop(
        string shimPath,
        SecurityIdentifier userSid,
        ApprovalLoopContext context)
    {
        lock (_gate)
        {
            _approvedGeneration = new TaskCompletionSource<long>(
                TaskCreationOptions.RunContinuationsAsynchronously);
            _approvalCancellation = new CancellationTokenSource();
            _approvalTask = RunApprovalLoopAsync(
                shimPath,
                userSid,
                context,
                _approvalCancellation.Token);
        }
    }

    private async Task RunApprovalLoopAsync(
        string shimPath,
        SecurityIdentifier userSid,
        ApprovalLoopContext context,
        CancellationToken cancellationToken)
    {
        var settings = _sessionSettings
            ?? throw new InvalidOperationException(
                "Core approval started without session settings.");
        var provider = new DelegateCoreLaunchApprovalProvider(
            (request, token) => ApproveCoreLaunchAsync(context, request, token));
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                var server = new CoreApprovalPipeServer(
                    new CoreApprovalServerSession(
                        settings,
                        shimPath,
                        userSid,
                        TimeSpan.FromMinutes(1),
                        TimeSpan.FromSeconds(10)),
                    provider);
                _ = await server.ApproveOnceAsync(cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (CoreSupervisionException exception)
            {
                LogApprovalFailure(_logger, exception.ErrorCode, exception);
                await DelayAfterApprovalFailureAsync(cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (IOException exception)
            {
                LogApprovalFailure(_logger, "approval_io_failure", exception);
                await DelayAfterApprovalFailureAsync(cancellationToken)
                    .ConfigureAwait(false);
            }
        }
    }

    private static async Task DelayAfterApprovalFailureAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            await Task.Delay(TimeSpan.FromMilliseconds(250), cancellationToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
    }

    private async ValueTask<CoreLaunchApproval> ApproveCoreLaunchAsync(
        ApprovalLoopContext context,
        CoreLaunchRequest request,
        CancellationToken cancellationToken)
    {
        var sourceJson = await File.ReadAllTextAsync(
            request.SourceConfigPath,
            cancellationToken).ConfigureAwait(false);
        var expectedCore = request.CoreKind == SupervisedCoreKind.Xray
            ? V2rayNCoreType.Xray
            : V2rayNCoreType.SingBox;
        var result = _adapter.Transform(new V2rayNConfigPatchRequest(
            CoreSupervisionProtocol.SupportedV2rayNVersion,
            expectedCore,
            sourceJson,
            context.Request.Configuration.MobileInterfaceName,
            new Socks5RelayEndpoint(
                IPAddress.Loopback.ToString(),
                context.Request.Configuration.DirectRelayPort,
                context.Request.Configuration.RelayUsername,
                context.Request.Configuration.RelayPassword),
            new DnsBrokerEndpoint(
                IPAddress.Loopback.ToString(),
                context.Request.Configuration.DnsBrokerPort)));
        if (!result.Succeeded || result.PatchedJson is null || result.PatchedSha256 is null)
        {
            return CoreLaunchApproval.Denied(
                request,
                result.Diagnostics.FirstOrDefault(static item =>
                    item.Severity == ConfigurationDiagnosticSeverity.Error)?.Code
                    ?? "configuration_patch_failed");
        }

        Directory.CreateDirectory(context.Request.PatchedConfigurationDirectory);
        var path = Path.Combine(
            context.Request.PatchedConfigurationDirectory,
            $"core-{request.Generation}-{request.RequestNonce}.json");
        var receipt = await WindowsSessionConfigurationWriter.CreateAsync(
            path,
            System.Text.Json.JsonDocument.Parse(result.PatchedJson).RootElement,
            "v2rayn-patched-runtime-configuration",
            context.Request.CoreUserSid,
            cancellationToken).ConfigureAwait(false);
        await context.PersistArtifact(
            new ManagedArtifact(receipt.Path, receipt.AppliedSha256, receipt.Purpose),
            cancellationToken).ConfigureAwait(false);
        lock (_gate)
        {
            _approvedGeneration.TrySetResult(request.Generation);
        }
        return new CoreLaunchApproval(
            CoreSupervisionProtocol.Version,
            Approved: true,
            ErrorCode: null,
            request.RequestNonce,
            ApprovalNonce: null,
            request.Generation,
            request.V2rayNVersion,
            request.CoreKind,
            context.ActualCorePath,
            context.ActualCoreSha256,
            receipt.Path,
            receipt.AppliedSha256,
            DateTimeOffset.UtcNow + TimeSpan.FromSeconds(10));
    }

    private async Task StopApprovalLoopAsync()
    {
        CancellationTokenSource? cancellation;
        Task? task;
        lock (_gate)
        {
            cancellation = _approvalCancellation;
            task = _approvalTask;
            _approvalCancellation = null;
            _approvalTask = null;
        }

        cancellation?.Cancel();
        try
        {
            if (task is not null)
            {
                await task.ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (cancellation?.IsCancellationRequested == true)
        {
        }
        finally
        {
            cancellation?.Dispose();
            _sessionSettings?.Dispose();
            _sessionSettings = null;
        }
    }

    private static ValueTask StrictTerminateProcessesAtPathAsync(
        string executablePath,
        CancellationToken cancellationToken)
    {
        var failures = new List<Exception>();
        foreach (var process in Process.GetProcessesByName(
                     Path.GetFileNameWithoutExtension(executablePath)))
        {
            using (process)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    var actualPath = process.MainModule?.FileName;
                    if (string.IsNullOrWhiteSpace(actualPath))
                    {
                        throw new InvalidOperationException(
                            $"PID {process.Id} did not expose an executable path for emergency identity verification.");
                    }

                    if (!string.Equals(
                            actualPath,
                            executablePath,
                            StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    process.Kill(entireProcessTree: true);
                    if (!process.WaitForExit(5000))
                    {
                        throw new TimeoutException(
                            $"PID {process.Id} at the approved core path did not exit within five seconds.");
                    }
                }
                catch (InvalidOperationException) when (process.HasExited)
                {
                    // Exiting between enumeration and identity verification is a
                    // confirmed-safe terminal state.
                }
                catch (Exception exception) when (exception is
                    InvalidOperationException or
                    System.ComponentModel.Win32Exception or
                    NotSupportedException or
                    TimeoutException)
                {
                    failures.Add(exception);
                }
            }
        }

        if (failures.Count == 1)
        {
            return ValueTask.FromException(failures[0]);
        }

        return failures.Count > 1
            ? ValueTask.FromException(new AggregateException(
                $"Processes at '{executablePath}' could not all be confirmed stopped.",
                failures))
            : ValueTask.CompletedTask;
    }

    private static void TerminateProcessesAtPath(string executablePath)
    {
        var fileName = Path.GetFileNameWithoutExtension(executablePath);
        foreach (var process in Process.GetProcessesByName(fileName))
        {
            using (process)
            {
                try
                {
                    if (string.Equals(
                            process.MainModule?.FileName,
                            executablePath,
                            StringComparison.OrdinalIgnoreCase))
                    {
                        process.Kill(entireProcessTree: true);
                        process.WaitForExit(5000);
                    }
                }
                catch (Exception exception) when (
                    exception is InvalidOperationException
                        or System.ComponentModel.Win32Exception
                        or NotSupportedException)
                {
                    // A process may exit between enumeration and identity verification.
                }
            }
        }
    }

    private static SupervisedCoreKind ParseCoreKind(string? value)
    {
        return value switch
        {
            "Xray" => SupervisedCoreKind.Xray,
            "SingBox" => SupervisedCoreKind.SingBox,
            _ => throw new CoreSupervisionException(
                "core_kind_unknown",
                "The observed v2rayN core kind is unsupported."),
        };
    }

    private static string NormalizeVersion(string value)
    {
        var version = Version.Parse(value);
        return $"{version.Major}.{version.Minor}.{version.Build}";
    }

    private static bool SessionFileExists(string path)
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

    private sealed record ApprovalLoopContext(
        CoreSupervisionConfigureRequest Request,
        string ActualCorePath,
        string ActualCoreSha256,
        PersistManagedArtifactCallback PersistArtifact);

    [LoggerMessage(
        EventId = 2301,
        Level = LogLevel.Error,
        Message = "Core launch approval remained fail-closed ({ReasonCode}).")]
    private static partial void LogApprovalFailure(
        ILogger logger,
        string reasonCode,
        Exception exception);
}
