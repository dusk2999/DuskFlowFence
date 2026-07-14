using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace DuskFlowFence.Service.Runtime;

public enum ManagedChildKind
{
    DnsBroker,
    DirectRelay,
}

public sealed record ManagedChildProcess(
    ManagedChildKind Kind,
    int ProcessId,
    string ExecutablePath,
    string ExecutableSha256,
    DateTimeOffset StartedAtUtc,
    string SessionConfigurationPath);

public interface IChildProcessSupervisor : IDisposable
{
    IReadOnlyCollection<ManagedChildProcess> Children { get; }

    ValueTask<ManagedChildProcess> StartAsync(
        ManagedChildKind kind,
        string executablePath,
        string sessionConfigurationPath,
        InteractiveUserSession user,
        CancellationToken cancellationToken = default);

    ValueTask StopAllAsync(CancellationToken cancellationToken = default);
}

internal enum ManagedChildTerminationOutcome
{
    ConfirmedExited,
    IdentityMismatch,
}

internal interface IManagedChildProcessPlatform
{
    ValueTask<ManagedChildTerminationOutcome> TerminateTreeAndWaitAsync(
        ManagedChildProcess expected,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);
}

internal sealed class ManagedChildProcessIdentityException(
    ManagedChildProcess expected)
    : InvalidOperationException(
        $"PID {expected.ProcessId} no longer matches the recorded {expected.Kind} child identity.")
{
    internal ManagedChildProcess RecordedIdentity { get; } = expected;
}

[SupportedOSPlatform("windows")]
public sealed partial class WindowsRestrictedChildProcessSupervisor :
    IChildProcessSupervisor
{
    private const uint DisableMaxPrivilege = 0x1;
    private const uint CreateSuspended = 0x00000004;
    private const uint CreateUnicodeEnvironment = 0x00000400;
    private const uint CreateNoWindow = 0x08000000;
    private const uint JobObjectLimitKillOnJobClose = 0x00002000;
    private readonly object _gate = new();
    private readonly Lazy<SafeFileHandle> _job;
    private readonly IManagedChildProcessPlatform _processes;
    private readonly Dictionary<ManagedChildKind, ManagedChildProcess> _children = [];
    private bool _disposed;

    public WindowsRestrictedChildProcessSupervisor()
        : this(CreateConfiguredJob, new WindowsManagedChildProcessPlatform(), [])
    {
    }

    internal WindowsRestrictedChildProcessSupervisor(
        SafeFileHandle job,
        IManagedChildProcessPlatform processes,
        IEnumerable<ManagedChildProcess> initialChildren)
        : this(() => job, processes, initialChildren)
    {
        ArgumentNullException.ThrowIfNull(job);
        _ = _job.Value;
    }

    internal WindowsRestrictedChildProcessSupervisor(
        Func<SafeFileHandle> jobFactory,
        IManagedChildProcessPlatform processes,
        IEnumerable<ManagedChildProcess> initialChildren)
    {
        ArgumentNullException.ThrowIfNull(jobFactory);
        _job = new Lazy<SafeFileHandle>(
            () => RequireUsableJob(jobFactory()),
            LazyThreadSafetyMode.ExecutionAndPublication);
        _processes = processes ?? throw new ArgumentNullException(nameof(processes));
        ArgumentNullException.ThrowIfNull(initialChildren);

        foreach (var child in initialChildren)
        {
            if (_children.ContainsKey(child.Kind))
            {
                throw new ArgumentException(
                    "Only one initial process per managed child kind is allowed.",
                    nameof(initialChildren));
            }

            _children.Add(child.Kind, child);
        }
    }

    public IReadOnlyCollection<ManagedChildProcess> Children
    {
        get
        {
            lock (_gate)
            {
                return _children.Values.ToArray();
            }
        }
    }

    public async ValueTask<ManagedChildProcess> StartAsync(
        ManagedChildKind kind,
        string executablePath,
        string sessionConfigurationPath,
        InteractiveUserSession user,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(user);
        var executable = RequireRegularExecutable(executablePath);
        var configuration = RequireRegularConfiguration(sessionConfigurationPath);
        lock (_gate)
        {
            if (_children.TryGetValue(kind, out var existing)
                && IsAlive(existing.ProcessId))
            {
                throw new InvalidOperationException(
                    $"A managed {kind} child process is already active.");
            }

            _children.Remove(kind);
        }

        cancellationToken.ThrowIfCancellationRequested();
        // Creating a Job Object is deliberately delayed until the first child
        // launch. Service bootstrap resolves this supervisor before durable
        // recovery; a Job API failure must not prevent journal restoration.
        var job = _job.Value;
        var created = StartRestrictedSuspended(executable, configuration, user);
        using (created.ProcessHandle)
        using (created.ThreadHandle)
        {
            if (!NativeMethods.AssignProcessToJobObject(job, created.ProcessHandle))
            {
                NativeMethods.TerminateProcess(created.ProcessHandle, 1);
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            }

            if (NativeMethods.ResumeThread(created.ThreadHandle) == uint.MaxValue)
            {
                NativeMethods.TerminateProcess(created.ProcessHandle, 1);
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            }
        }

        var child = new ManagedChildProcess(
            kind,
            checked((int)created.ProcessId),
            executable,
            await global::DuskFlowFence.V2rayN.Abstractions.Supervision.CoreFileHash
                .Sha256Async(executable, cancellationToken).ConfigureAwait(false),
            GetProcessStartTimeUtc(checked((int)created.ProcessId)),
            configuration);
        lock (_gate)
        {
            _children[kind] = child;
        }

        await Task.Delay(TimeSpan.FromMilliseconds(300), cancellationToken)
            .ConfigureAwait(false);
        if (!IsAlive(child.ProcessId))
        {
            lock (_gate)
            {
                _children.Remove(kind);
            }

            throw new InvalidOperationException(
                $"The managed {kind} child exited during startup validation.");
        }

        return child;
    }

    public async ValueTask StopAllAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        cancellationToken.ThrowIfCancellationRequested();
        ManagedChildProcess[] children;
        lock (_gate)
        {
            children = _children.Values.ToArray();
        }

        var failures = new List<Exception>();
        foreach (var child in children)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var outcome = await _processes.TerminateTreeAndWaitAsync(
                    child,
                    TimeSpan.FromSeconds(5),
                    cancellationToken).ConfigureAwait(false);
                if (outcome != ManagedChildTerminationOutcome.ConfirmedExited)
                {
                    failures.Add(new ManagedChildProcessIdentityException(child));
                    continue;
                }

                lock (_gate)
                {
                    if (_children.TryGetValue(child.Kind, out var current)
                        && current == child)
                    {
                        _children.Remove(child.Kind);
                    }
                }
            }
            catch (Exception exception) when (
                exception is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested)
            {
                failures.Add(exception);
            }
        }

        if (failures.Count == 1)
        {
            throw failures[0];
        }

        if (failures.Count > 1)
        {
            throw new AggregateException(
                "One or more managed child processes could not be confirmed stopped.",
                failures);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (_job.IsValueCreated)
        {
            _job.Value.Dispose();
        }
        lock (_gate)
        {
            _children.Clear();
        }
    }

    private static CreatedProcess StartRestrictedSuspended(
        string executable,
        string configuration,
        InteractiveUserSession user)
    {
        using var interactiveToken =
            WindowsInteractiveUserSessionResolver.OpenActiveToken(user.SessionId);
        if (!NativeMethods.CreateRestrictedToken(
                interactiveToken,
                DisableMaxPrivilege,
                0,
                IntPtr.Zero,
                0,
                IntPtr.Zero,
                0,
                IntPtr.Zero,
                out var restrictedToken))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        using (restrictedToken)
        {
            if (!NativeMethods.CreateEnvironmentBlock(
                    out var environment,
                    restrictedToken,
                    inherit: false))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            }

            try
            {
                var startup = new StartupInfo
                {
                    Cb = checked((uint)Marshal.SizeOf<StartupInfo>()),
                };
                var commandLine = string.Concat(
                    Quote(executable),
                    " --session-config ",
                    Quote(configuration));
                if (!NativeMethods.CreateProcessAsUser(
                        restrictedToken,
                        executable,
                        commandLine,
                        IntPtr.Zero,
                        IntPtr.Zero,
                        inheritHandles: false,
                        CreateSuspended | CreateUnicodeEnvironment | CreateNoWindow,
                        environment,
                        Path.GetDirectoryName(executable),
                        ref startup,
                        out var processInformation))
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError());
                }

                return new CreatedProcess(
                    new SafeWaitHandle(processInformation.Process, ownsHandle: true),
                    new SafeWaitHandle(processInformation.Thread, ownsHandle: true),
                    processInformation.ProcessId);
            }
            finally
            {
                NativeMethods.DestroyEnvironmentBlock(environment);
            }
        }
    }

    private static SafeFileHandle CreateConfiguredJob()
    {
        var job = NativeMethods.CreateJobObject(IntPtr.Zero, null);
        if (job.IsInvalid)
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        var limits = new JobObjectExtendedLimitInformation
        {
            BasicLimitInformation = new JobObjectBasicLimitInformation
            {
                LimitFlags = JobObjectLimitKillOnJobClose,
            },
        };
        var length = Marshal.SizeOf<JobObjectExtendedLimitInformation>();
        var pointer = Marshal.AllocHGlobal(length);
        try
        {
            Marshal.StructureToPtr(limits, pointer, fDeleteOld: false);
            if (!NativeMethods.SetInformationJobObject(
                job,
                9,
                pointer,
                checked((uint)length)))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            }

            return job;
        }
        catch
        {
            job.Dispose();
            throw;
        }
        finally
        {
            Marshal.FreeHGlobal(pointer);
        }
    }

    private static SafeFileHandle RequireUsableJob(SafeFileHandle? job)
    {
        if (job is null)
        {
            throw new InvalidOperationException(
                "The child-process Job factory returned no handle.");
        }

        if (job.IsInvalid || job.IsClosed)
        {
            job.Dispose();
            throw new InvalidOperationException(
                "The child-process Job factory returned an invalid handle.");
        }

        return job;
    }

    private static string Quote(string value)
    {
        return string.Concat('"', value.Replace("\"", "\\\"", StringComparison.Ordinal), '"');
    }

    private static string RequireRegularExecutable(string path)
    {
        var full = Path.GetFullPath(path);
        if (!Path.IsPathFullyQualified(full)
            || !string.Equals(Path.GetExtension(full), ".exe", StringComparison.OrdinalIgnoreCase)
            || !File.Exists(full)
            || (File.GetAttributes(full) & FileAttributes.ReparsePoint) != 0)
        {
            throw new ArgumentException("The child executable path is invalid.", nameof(path));
        }

        return full;
    }

    private static string RequireRegularConfiguration(string path)
    {
        var full = Path.GetFullPath(path);
        if (!Path.IsPathFullyQualified(full)
            || !string.Equals(Path.GetExtension(full), ".json", StringComparison.OrdinalIgnoreCase)
            || !File.Exists(full)
            || (File.GetAttributes(full) & FileAttributes.ReparsePoint) != 0)
        {
            throw new ArgumentException("The child configuration path is invalid.", nameof(path));
        }

        return full;
    }

    private static bool IsAlive(int processId)
    {
        try
        {
            using var process = Process.GetProcessById(processId);
            return !process.HasExited;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static DateTimeOffset GetProcessStartTimeUtc(int processId)
    {
        using var process = Process.GetProcessById(processId);
        return new DateTimeOffset(process.StartTime.ToUniversalTime(), TimeSpan.Zero);
    }

    private sealed record CreatedProcess(
        SafeWaitHandle ProcessHandle,
        SafeWaitHandle ThreadHandle,
        uint ProcessId);

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        internal uint Cb;
        private IntPtr reserved;
        private IntPtr desktop;
        private IntPtr title;
        private uint x;
        private uint y;
        private uint xSize;
        private uint ySize;
        private uint xCountChars;
        private uint yCountChars;
        private uint fillAttribute;
        private uint flags;
        private ushort showWindow;
        private ushort reserved2;
        private IntPtr reservedPointer;
        private IntPtr standardInput;
        private IntPtr standardOutput;
        private IntPtr standardError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        internal IntPtr Process;
        internal IntPtr Thread;
        internal uint ProcessId;
        private uint threadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectBasicLimitInformation
    {
        private long perProcessUserTimeLimit;
        private long perJobUserTimeLimit;
        internal uint LimitFlags;
        private nuint minimumWorkingSetSize;
        private nuint maximumWorkingSetSize;
        private uint activeProcessLimit;
        private nuint affinity;
        private uint priorityClass;
        private uint schedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters
    {
        private ulong readOperationCount;
        private ulong writeOperationCount;
        private ulong otherOperationCount;
        private ulong readTransferCount;
        private ulong writeTransferCount;
        private ulong otherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectExtendedLimitInformation
    {
        internal JobObjectBasicLimitInformation BasicLimitInformation;
        private IoCounters ioInfo;
        private nuint processMemoryLimit;
        private nuint jobMemoryLimit;
        private nuint peakProcessMemoryUsed;
        private nuint peakJobMemoryUsed;
    }

    private static partial class NativeMethods
    {
        [LibraryImport("kernel32.dll", EntryPoint = "CreateJobObjectW", SetLastError = true,
            StringMarshalling = StringMarshalling.Utf16)]
        internal static partial SafeFileHandle CreateJobObject(
            IntPtr jobAttributes,
            string? name);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool SetInformationJobObject(
            SafeFileHandle job,
            int informationClass,
            IntPtr information,
            uint informationLength);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool AssignProcessToJobObject(
            SafeFileHandle job,
            SafeWaitHandle process);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        internal static partial uint ResumeThread(SafeWaitHandle thread);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool TerminateProcess(
            SafeWaitHandle process,
            uint exitCode);

        [LibraryImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool CreateRestrictedToken(
            SafeAccessTokenHandle existingToken,
            uint flags,
            uint disableSidCount,
            IntPtr sidsToDisable,
            uint deletePrivilegeCount,
            IntPtr privilegesToDelete,
            uint restrictedSidCount,
            IntPtr sidsToRestrict,
            out SafeAccessTokenHandle newToken);

        [LibraryImport("userenv.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool CreateEnvironmentBlock(
            out IntPtr environment,
            SafeAccessTokenHandle token,
            [MarshalAs(UnmanagedType.Bool)] bool inherit);

        [LibraryImport("userenv.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool DestroyEnvironmentBlock(IntPtr environment);

        [LibraryImport("advapi32.dll", EntryPoint = "CreateProcessAsUserW", SetLastError = true,
            StringMarshalling = StringMarshalling.Utf16)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool CreateProcessAsUser(
            SafeAccessTokenHandle token,
            string applicationName,
            [MarshalAs(UnmanagedType.LPWStr)] string commandLine,
            IntPtr processAttributes,
            IntPtr threadAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool inheritHandles,
            uint creationFlags,
            IntPtr environment,
            string? currentDirectory,
            ref StartupInfo startupInfo,
            out ProcessInformation processInformation);
    }
}

internal sealed class WindowsManagedChildProcessPlatform : IManagedChildProcessPlatform
{
    public async ValueTask<ManagedChildTerminationOutcome> TerminateTreeAndWaitAsync(
        ManagedChildProcess expected,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(timeout, TimeSpan.Zero);

        Process process;
        try
        {
            process = Process.GetProcessById(expected.ProcessId);
        }
        catch (ArgumentException)
        {
            return ManagedChildTerminationOutcome.ConfirmedExited;
        }

        using (process)
        {
            if (process.HasExited)
            {
                return ManagedChildTerminationOutcome.ConfirmedExited;
            }

            string? actualPath;
            DateTimeOffset actualStart;
            try
            {
                actualPath = process.MainModule?.FileName;
                actualStart = new DateTimeOffset(
                    process.StartTime.ToUniversalTime(),
                    TimeSpan.Zero);
            }
            catch (InvalidOperationException) when (process.HasExited)
            {
                return ManagedChildTerminationOutcome.ConfirmedExited;
            }

            if (actualPath is null
                || !string.Equals(
                    Path.GetFullPath(actualPath),
                    Path.GetFullPath(expected.ExecutablePath),
                    StringComparison.OrdinalIgnoreCase)
                || actualStart != expected.StartedAtUtc)
            {
                return ManagedChildTerminationOutcome.IdentityMismatch;
            }

            var actualHash = await global::DuskFlowFence.V2rayN.Abstractions.Supervision
                .CoreFileHash.Sha256Async(actualPath, cancellationToken)
                .ConfigureAwait(false);
            if (!global::DuskFlowFence.V2rayN.Abstractions.Supervision.CoreFileHash.Equals(
                actualHash,
                expected.ExecutableSha256))
            {
                return ManagedChildTerminationOutcome.IdentityMismatch;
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
                    $"Timed out waiting for managed child PID {expected.ProcessId} to exit.");
            }

            if (!process.HasExited)
            {
                throw new InvalidOperationException(
                    $"Managed child PID {expected.ProcessId} did not confirm exit.");
            }

            return ManagedChildTerminationOutcome.ConfirmedExited;
        }
    }
}
