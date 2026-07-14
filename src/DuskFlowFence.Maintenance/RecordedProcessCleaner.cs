using System.Diagnostics;
using System.Security.Cryptography;

namespace DuskFlowFence.Maintenance;

internal sealed record RunningProcessSnapshot(
    bool Exists,
    string? ExecutablePath,
    DateTimeOffset? StartedAtUtc);

internal interface IRecordedProcessPlatform
{
    ValueTask<RunningProcessSnapshot> InspectAsync(
        int processId,
        CancellationToken cancellationToken = default);

    ValueTask<string> ComputeSha256Async(
        string path,
        CancellationToken cancellationToken = default);

    ValueTask<bool> TerminateAndWaitIfIdentityMatchesAsync(
        int processId,
        string expectedExecutablePath,
        string expectedExecutableSha256,
        DateTimeOffset expectedStartedAtUtc,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);
}

internal sealed class RecordedProcessCleaner : IRecordedProcessCleaner
{
    private static readonly TimeSpan TerminationTimeout = TimeSpan.FromSeconds(10);
    private readonly string _installationRoot;
    private readonly IRecordedProcessPlatform _processes;

    internal RecordedProcessCleaner(
        string installationRoot,
        IRecordedProcessPlatform processes)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(installationRoot);
        if (!Path.IsPathFullyQualified(installationRoot))
        {
            throw new ArgumentException(
                "Installation root must be absolute.",
                nameof(installationRoot));
        }

        _installationRoot = EnsureTrailingSeparator(Path.GetFullPath(installationRoot));
        _processes = processes ?? throw new ArgumentNullException(nameof(processes));
    }

    public async ValueTask<ComponentRecoveryResult> RestoreAsync(
        IReadOnlyCollection<RecordedProcessIdentity> processes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(processes);
        var findings = new List<MaintenanceFinding>();
        foreach (var recorded in processes)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!TryValidateRecord(recorded, out var expectedPath))
            {
                findings.Add(new MaintenanceFinding(
                    "process.record-not-owned",
                    MaintenanceFindingSeverity.Conflict,
                    "进程记录不属于安装目录内的 DuskFlowFence helper，拒绝终止。",
                    recorded.ExecutablePath));
                continue;
            }

            var current = await _processes.InspectAsync(
                recorded.ProcessId,
                cancellationToken).ConfigureAwait(false);
            if (!current.Exists)
            {
                findings.Add(new MaintenanceFinding(
                    "process.already-exited",
                    MaintenanceFindingSeverity.Information,
                    $"已记录进程 {recorded.ProcessId} 已退出。"));
                continue;
            }

            if (current.ExecutablePath is null
                || !PathEquals(current.ExecutablePath, expectedPath)
                || !IsUnderInstallationRoot(current.ExecutablePath)
                || current.StartedAtUtc != recorded.StartedAtUtc)
            {
                findings.Add(new MaintenanceFinding(
                    "process.identity-conflict",
                    MaintenanceFindingSeverity.Conflict,
                    $"PID {recorded.ProcessId} 已被其他进程占用或映像身份不匹配，已保留。",
                    current.ExecutablePath));
                continue;
            }

            var currentHash = await _processes.ComputeSha256Async(
                current.ExecutablePath,
                cancellationToken).ConfigureAwait(false);
            if (!string.Equals(
                    currentHash,
                    recorded.ExecutableSha256,
                    StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new MaintenanceFinding(
                    "process.image-hash-conflict",
                    MaintenanceFindingSeverity.Conflict,
                    $"PID {recorded.ProcessId} 的映像哈希不匹配，已保留。",
                    current.ExecutablePath));
                continue;
            }

            var terminated = await _processes.TerminateAndWaitIfIdentityMatchesAsync(
                recorded.ProcessId,
                expectedPath,
                recorded.ExecutableSha256,
                recorded.StartedAtUtc,
                TerminationTimeout,
                cancellationToken).ConfigureAwait(false);
            if (!terminated)
            {
                findings.Add(new MaintenanceFinding(
                    "process.identity-changed-before-termination",
                    MaintenanceFindingSeverity.Conflict,
                    $"PID {recorded.ProcessId} 在终止前身份发生变化，已保留。",
                    expectedPath));
                continue;
            }

            var after = await _processes.InspectAsync(
                recorded.ProcessId,
                cancellationToken).ConfigureAwait(false);
            findings.Add(after.Exists
                ? new MaintenanceFinding(
                    "process.termination-not-confirmed",
                    MaintenanceFindingSeverity.Failure,
                    $"PID {recorded.ProcessId} 终止后仍存在。",
                    expectedPath)
                : new MaintenanceFinding(
                    "process.terminated",
                    MaintenanceFindingSeverity.Information,
                    $"已终止 journal 精确记录的 {recorded.Kind} 进程 {recorded.ProcessId}。",
                    expectedPath));
        }

        return new ComponentRecoveryResult([.. findings]);
    }

    private bool TryValidateRecord(
        RecordedProcessIdentity recorded,
        out string expectedPath)
    {
        expectedPath = recorded.ExecutablePath;
        if (recorded.ProcessId <= 0
            || string.IsNullOrWhiteSpace(recorded.ExecutablePath)
            || !Path.IsPathFullyQualified(recorded.ExecutablePath)
            || !IsSha256(recorded.ExecutableSha256)
            || recorded.StartedAtUtc == default)
        {
            return false;
        }

        expectedPath = Path.GetFullPath(recorded.ExecutablePath);
        if (!IsUnderInstallationRoot(expectedPath))
        {
            return false;
        }

        var expectedFileName = recorded.Kind switch
        {
            RecordedProcessKind.DnsBroker => "DuskFlowFence.DnsBroker.exe",
            RecordedProcessKind.DirectRelay => "DuskFlowFence.DirectRelay.exe",
            RecordedProcessKind.CoreShim => "DuskFlowFence.CoreShim.exe",
            _ => string.Empty,
        };
        return string.Equals(
            Path.GetFileName(expectedPath),
            expectedFileName,
            StringComparison.OrdinalIgnoreCase);
    }

    private bool IsUnderInstallationRoot(string path)
    {
        var fullPath = Path.GetFullPath(path);
        return fullPath.StartsWith(_installationRoot, StringComparison.OrdinalIgnoreCase);
    }

    private static bool PathEquals(string first, string second)
    {
        return string.Equals(
            Path.GetFullPath(first),
            Path.GetFullPath(second),
            StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsSha256(string value)
    {
        return value.Length == SHA256.HashSizeInBytes * 2
            && value.All(static character => character is >= '0' and <= '9'
                or >= 'a' and <= 'f'
                or >= 'A' and <= 'F');
    }

    private static string EnsureTrailingSeparator(string path)
    {
        return Path.EndsInDirectorySeparator(path)
            ? path
            : path + Path.DirectorySeparatorChar;
    }
}

internal sealed class WindowsRecordedProcessPlatform : IRecordedProcessPlatform
{
    public ValueTask<RunningProcessSnapshot> InspectAsync(
        int processId,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            using var process = Process.GetProcessById(processId);
            if (process.HasExited)
            {
                return ValueTask.FromResult(new RunningProcessSnapshot(false, null, null));
            }

            var path = process.MainModule?.FileName;
            var startedAt = new DateTimeOffset(process.StartTime.ToUniversalTime(), TimeSpan.Zero);
            return ValueTask.FromResult(new RunningProcessSnapshot(true, path, startedAt));
        }
        catch (ArgumentException)
        {
            return ValueTask.FromResult(new RunningProcessSnapshot(false, null, null));
        }
        catch (InvalidOperationException)
        {
            return ValueTask.FromResult(new RunningProcessSnapshot(false, null, null));
        }
    }

    public async ValueTask<string> ComputeSha256Async(
        string path,
        CancellationToken cancellationToken = default)
    {
        await using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read | FileShare.Delete,
            64 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        return Convert.ToHexString(
            await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false));
    }

    public async ValueTask<bool> TerminateAndWaitIfIdentityMatchesAsync(
        int processId,
        string expectedExecutablePath,
        string expectedExecutableSha256,
        DateTimeOffset expectedStartedAtUtc,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        try
        {
            using var process = Process.GetProcessById(processId);
            if (process.HasExited)
            {
                return true;
            }

            var actualPath = process.MainModule?.FileName;
            var actualStartedAt = new DateTimeOffset(
                process.StartTime.ToUniversalTime(),
                TimeSpan.Zero);
            if (actualPath is null
                || !string.Equals(
                    Path.GetFullPath(actualPath),
                    Path.GetFullPath(expectedExecutablePath),
                    StringComparison.OrdinalIgnoreCase)
                || actualStartedAt != expectedStartedAtUtc)
            {
                return false;
            }

            var actualHash = await ComputeSha256Async(actualPath, cancellationToken)
                .ConfigureAwait(false);
            if (!string.Equals(
                actualHash,
                expectedExecutableSha256,
                StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            process.Kill(entireProcessTree: true);
            using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken);
            timeoutSource.CancelAfter(timeout);
            try
            {
                await process.WaitForExitAsync(timeoutSource.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException(
                    $"Timed out waiting for recorded helper PID {processId} to exit.");
            }

            if (!process.HasExited)
            {
                throw new InvalidOperationException(
                    $"Recorded helper PID {processId} did not confirm exit.");
            }

            return true;
        }
        catch (ArgumentException)
        {
            return true;
        }
        catch (InvalidOperationException)
        {
            return true;
        }
    }
}
