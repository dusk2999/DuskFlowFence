using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using DuskFlowFence.Recovery.Windows;
using Microsoft.Win32.SafeHandles;

namespace DuskFlowFence.Maintenance;

internal static class WindowsServiceMaintenance
{
    internal const string ServiceName = "DuskFlowFence";
    private const int ServiceDoesNotExist = 1060;
    private const int ErrorInsufficientBuffer = 122;
    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryConfig = 0x0001;
    private const uint ServiceChangeConfig = 0x0002;
    private const uint ServiceQueryStatus = 0x0004;
    private const uint ServiceNoChange = 0xffffffff;
    private const uint ServiceConfigDescription = 1;
    private const uint ServiceConfigFailureActions = 2;
    private const uint ServiceConfigDelayedAutoStartInfo = 3;
    private const uint ServiceConfigFailureActionsFlag = 4;
    private const uint ServiceStopped = 1;
    private const uint ServiceRunning = 4;
    private const int ScStatusProcessInfo = 0;

    internal static bool Exists()
    {
        using var controller = new ServiceController(ServiceName);
        try
        {
            _ = controller.Status;
            return true;
        }
        catch (InvalidOperationException exception)
            when (exception.InnerException is Win32Exception
            {
                NativeErrorCode: ServiceDoesNotExist,
            })
        {
            return false;
        }
    }

    internal static Task StopAsync(TimeSpan timeout)
    {
        using var controller = OpenExistingOrNull();
        if (controller is null)
        {
            return Task.CompletedTask;
        }

        controller.Refresh();
        if (controller.Status == ServiceControllerStatus.Stopped)
        {
            return Task.CompletedTask;
        }

        if (controller.Status != ServiceControllerStatus.StopPending)
        {
            if (!controller.CanStop)
            {
                throw new InvalidOperationException(
                    $"Service {ServiceName} does not accept a normal stop request.");
            }

            controller.Stop();
        }

        controller.WaitForStatus(ServiceControllerStatus.Stopped, timeout);
        controller.Refresh();
        if (controller.Status != ServiceControllerStatus.Stopped)
        {
            throw new InvalidOperationException(
                $"Service {ServiceName} did not reach Stopped.");
        }

        return Task.CompletedTask;
    }

    internal static Task StartAsync(TimeSpan timeout)
    {
        using var controller = OpenExistingOrNull()
            ?? throw new InvalidOperationException($"Service {ServiceName} is not installed.");
        controller.Refresh();
        if (controller.Status == ServiceControllerStatus.Running)
        {
            return Task.CompletedTask;
        }

        if (controller.Status != ServiceControllerStatus.StartPending)
        {
            controller.Start();
        }

        controller.WaitForStatus(ServiceControllerStatus.Running, timeout);
        controller.Refresh();
        if (controller.Status != ServiceControllerStatus.Running)
        {
            throw new InvalidOperationException(
                $"Service {ServiceName} did not reach Running.");
        }

        return Task.CompletedTask;
    }

    internal static WindowsServiceConfigurationSnapshot CaptureRecoverableConfiguration()
    {
        using var manager = OpenManager();
        using var service = OpenServiceOrThrow(
            manager,
            ServiceQueryConfig | ServiceQueryStatus);
        var snapshot = CaptureConfiguration(service);
        WindowsServiceConfigurationSnapshotContract.Validate(snapshot);
        _ = WindowsServiceProductIdentity.VerifyOwnedServiceCommand(snapshot.BinaryPath);
        return snapshot;
    }

    internal static void VerifyConfiguration(
        WindowsServiceConfigurationSnapshot expected)
    {
        WindowsServiceConfigurationSnapshotContract.Validate(expected);
        var actual = CaptureRecoverableConfiguration();
        if (!WindowsServiceConfigurationSnapshotContract.ConfigurationEquals(
                expected,
                actual,
                out var mismatch))
        {
            throw new InvalidOperationException(
                $"The service configuration does not match the rollback snapshot: {mismatch}.");
        }
    }

    internal static async Task RestoreConfigurationAndRuntimeAsync(
        WindowsServiceConfigurationSnapshot snapshot,
        TimeSpan timeout)
    {
        WindowsServiceConfigurationSnapshotContract.Validate(snapshot);
        using (var manager = OpenManager())
        using (var service = OpenServiceOrThrow(
                   manager,
                   ServiceQueryConfig | ServiceChangeConfig | ServiceQueryStatus))
        {
            ApplyConfiguration(service, snapshot);
        }

        VerifyConfiguration(snapshot);
        if (snapshot.WasRunning)
        {
            await StartAsync(timeout).ConfigureAwait(false);
        }
        else
        {
            using var controller = OpenExistingOrNull()
                ?? throw new InvalidOperationException(
                    $"Service {ServiceName} disappeared after configuration restore.");
            controller.Refresh();
            if (controller.Status != ServiceControllerStatus.Stopped)
            {
                throw new InvalidOperationException(
                    $"Service {ServiceName} was originally stopped but is no longer Stopped.");
            }
        }

        VerifyConfiguration(snapshot);
    }

    internal static async Task InstallOrUpdateAsync(
        string serviceBinary,
        TimeSpan timeout)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceBinary);
        if (!Path.IsPathFullyQualified(serviceBinary))
        {
            throw new ArgumentException("The service binary path must be absolute.", nameof(serviceBinary));
        }

        var fullPath = Path.GetFullPath(serviceBinary);
        _ = new InstallTreeSecurityValidator(new WindowsInstallTreeSecurityPlatform())
            .ValidateForServiceInstall(fullPath);
        _ = WindowsServiceProductIdentity.VerifyOwnedExecutable(fullPath);
        var readinessTimer = Stopwatch.StartNew();

        if (Exists())
        {
            _ = CaptureRecoverableConfiguration();
            RunSc(
                "config",
                ServiceName,
                "binPath=",
                QuoteServiceBinaryPath(fullPath),
                "start=",
                "auto",
                "obj=",
                "LocalSystem",
                "DisplayName=",
                "DuskFlowFence Protection Service");
        }
        else
        {
            RunSc(
                "create",
                ServiceName,
                "binPath=",
                QuoteServiceBinaryPath(fullPath),
                "start=",
                "auto",
                "obj=",
                "LocalSystem",
                "DisplayName=",
                "DuskFlowFence Protection Service");
        }

        RunSc(
            "description",
            ServiceName,
            "DuskFlowFence privileged traffic protection and recovery service.");
        RunSc(
            "failure",
            ServiceName,
            "reset=",
            "86400",
            "actions=",
            "restart/0/restart/10000/restart/60000");
        RunSc("failureflag", ServiceName, "1");
        await StartAsync(timeout).ConfigureAwait(false);

        var remaining = timeout - readinessTimer.Elapsed;
        if (remaining <= ServiceReadinessVerifier.DefaultStableRunningDuration)
        {
            throw new System.TimeoutException(
                "No time remained to prove stable service readiness after SCM startup.");
        }

        var paths = DuskFlowFenceProgramDataPaths.CreateDefault();
        var fileSecurity = new WindowsProgramDataFileSecurity();
        var markerStore = new AtomicServiceReadinessMarkerStore(
            paths.ServiceReadinessPath,
            fileSecurity,
            fileSecurity);
        var readinessPlatform = new WindowsServiceReadinessPlatform(
            markerStore,
            new WindowsServiceStateDirectorySecurity(),
            paths,
            TimeProvider.System);
        await new ServiceReadinessVerifier(readinessPlatform).WaitAsync(
            WindowsServiceReadinessPlatform.ReadExpectedServiceVersion(fullPath),
            remaining).ConfigureAwait(false);
    }

    internal static ServiceProcessObservation ObserveProcess()
    {
        using var manager = OpenManager();
        using var service = OpenService(
            manager,
            ServiceName,
            ServiceQueryStatus);
        if (service.IsInvalid)
        {
            var error = Marshal.GetLastWin32Error();
            if (error == ServiceDoesNotExist)
            {
                return new ServiceProcessObservation(false, 0, default);
            }

            service.Dispose();
            ThrowLastWin32("OpenService(readiness)");
        }

        var status = ReadStatusProcess(service);
        if (status.CurrentState != ServiceRunning
            || status.ProcessId is 0 or > int.MaxValue)
        {
            return new ServiceProcessObservation(false, 0, default);
        }

        try
        {
            using var process = Process.GetProcessById(checked((int)status.ProcessId));
            if (process.HasExited)
            {
                return new ServiceProcessObservation(false, 0, default);
            }

            return new ServiceProcessObservation(
                true,
                process.Id,
                process.StartTime.ToUniversalTime());
        }
        catch (Exception exception) when (
            exception is ArgumentException
                or InvalidOperationException
                or Win32Exception)
        {
            return new ServiceProcessObservation(false, 0, default);
        }
    }

    internal static async Task DeleteStoppedAsync(
        string expectedServiceBinary,
        TimeSpan timeout)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedServiceBinary);
        using (var controller = OpenExistingOrNull())
        {
            if (controller is null)
            {
                return;
            }

            controller.Refresh();
            if (controller.Status != ServiceControllerStatus.Stopped)
            {
                throw new InvalidOperationException(
                    $"Service {ServiceName} must remain Stopped after verified recovery before deletion.");
            }
        }

        var existing = CaptureRecoverableConfiguration();
        WindowsServiceProductIdentity.VerifyMatchesExpectedExecutable(
            existing.BinaryPath,
            expectedServiceBinary);

        RunSc("delete", ServiceName);
        var deadline = DateTime.UtcNow + timeout;
        while (Exists())
        {
            if (DateTime.UtcNow >= deadline)
            {
                throw new System.TimeoutException(
                    $"Service {ServiceName} remained registered after delete.");
            }

            await Task.Delay(TimeSpan.FromMilliseconds(250)).ConfigureAwait(false);
        }
    }

    private static WindowsServiceConfigurationSnapshot CaptureConfiguration(
        SafeServiceHandle service)
    {
        using var primaryBuffer = QueryPrimaryConfiguration(service);
        var primary = Marshal.PtrToStructure<NativeQueryServiceConfig>(
            primaryBuffer.DangerousGetHandle());
        var description = ReadDescription(service);
        var delayedAutoStart = ReadConfig2<ServiceDelayedAutoStartInfo>(
            service,
            ServiceConfigDelayedAutoStartInfo).DelayedAutoStart != 0;
        var failureActions = ReadFailureActions(service);
        var failureFlag = ReadConfig2<ServiceFailureActionsFlag>(
            service,
            ServiceConfigFailureActionsFlag).FailureActionsOnNonCrashFailures != 0;
        var state = ReadCurrentState(service);
        if (state is not ServiceStopped and not ServiceRunning)
        {
            throw new InvalidOperationException(
                "The existing service is in a transitional or paused state; a stable rollback snapshot cannot be captured.");
        }

        return new WindowsServiceConfigurationSnapshot(
            WindowsServiceConfigurationSnapshotContract.CurrentSchemaVersion,
            ServiceName,
            ReadRequiredString(primary.BinaryPathName, "binary path"),
            primary.ServiceType,
            primary.StartType,
            primary.ErrorControl,
            ReadOptionalString(primary.LoadOrderGroup),
            primary.TagId,
            ReadRequiredString(primary.ServiceStartName, "account"),
            ReadRequiredString(primary.DisplayName, "display name"),
            description,
            ReadMultiString(primary.Dependencies),
            delayedAutoStart,
            failureActions,
            failureFlag,
            state == ServiceRunning);
    }

    private static void ApplyConfiguration(
        SafeServiceHandle service,
        WindowsServiceConfigurationSnapshot snapshot)
    {
        var dependencies = Marshal.StringToHGlobalUni(
            snapshot.Dependencies.Length == 0
                ? "\0"
                : $"{string.Join('\0', snapshot.Dependencies)}\0\0");
        var tagId = Marshal.AllocHGlobal(sizeof(uint));
        try
        {
            Marshal.WriteInt32(tagId, unchecked((int)snapshot.TagId));
            if (!ChangeServiceConfig(
                    service,
                    snapshot.ServiceType,
                    snapshot.StartType,
                    snapshot.ErrorControl,
                    snapshot.BinaryPath,
                    snapshot.LoadOrderGroup ?? string.Empty,
                    tagId,
                    dependencies,
                    snapshot.AccountName,
                    null,
                    snapshot.DisplayName))
            {
                ThrowLastWin32("ChangeServiceConfig");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(tagId);
            Marshal.FreeHGlobal(dependencies);
        }

        ApplyDescription(service, snapshot.Description);
        ChangeConfig2(
            service,
            ServiceConfigDelayedAutoStartInfo,
            new ServiceDelayedAutoStartInfo(snapshot.DelayedAutoStart ? 1 : 0));
        ApplyFailureActions(service, snapshot.FailureActions);
        ChangeConfig2(
            service,
            ServiceConfigFailureActionsFlag,
            new ServiceFailureActionsFlag(
                snapshot.FailureActionsOnNonCrashFailures ? 1 : 0));
    }

    private static void ApplyDescription(SafeServiceHandle service, string? description)
    {
        var text = Marshal.StringToHGlobalUni(description ?? string.Empty);
        try
        {
            ChangeConfig2(
                service,
                ServiceConfigDescription,
                new ServiceDescription(text));
        }
        finally
        {
            Marshal.FreeHGlobal(text);
        }
    }

    private static void ApplyFailureActions(
        SafeServiceHandle service,
        WindowsServiceFailureActionsSnapshot snapshot)
    {
        var rebootMessage = Marshal.StringToHGlobalUni(snapshot.RebootMessage ?? string.Empty);
        var command = Marshal.StringToHGlobalUni(snapshot.Command ?? string.Empty);
        var actions = snapshot.Actions.Length == 0
            ? IntPtr.Zero
            : Marshal.AllocHGlobal(
                checked(Marshal.SizeOf<ScAction>() * snapshot.Actions.Length));
        try
        {
            for (var index = 0; index < snapshot.Actions.Length; index++)
            {
                Marshal.StructureToPtr(
                    new ScAction(
                        snapshot.Actions[index].Type,
                        snapshot.Actions[index].DelayMilliseconds),
                    IntPtr.Add(actions, index * Marshal.SizeOf<ScAction>()),
                    fDeleteOld: false);
            }

            ChangeConfig2(
                service,
                ServiceConfigFailureActions,
                new ServiceFailureActions(
                    snapshot.ResetPeriodSeconds,
                    rebootMessage,
                    command,
                    checked((uint)snapshot.Actions.Length),
                    actions));
        }
        finally
        {
            if (actions != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(actions);
            }

            Marshal.FreeHGlobal(command);
            Marshal.FreeHGlobal(rebootMessage);
        }
    }

    private static WindowsServiceFailureActionsSnapshot ReadFailureActions(
        SafeServiceHandle service)
    {
        using var buffer = QueryConfig2(service, ServiceConfigFailureActions);
        var native = Marshal.PtrToStructure<ServiceFailureActions>(buffer.DangerousGetHandle());
        var count = checked((int)native.ActionCount);
        if (count is < 0 or > 128 || (count > 0 && native.Actions == IntPtr.Zero))
        {
            throw new InvalidDataException("The SCM returned invalid service failure actions.");
        }

        var actions = new WindowsServiceActionSnapshot[count];
        for (var index = 0; index < count; index++)
        {
            var action = Marshal.PtrToStructure<ScAction>(
                IntPtr.Add(native.Actions, index * Marshal.SizeOf<ScAction>()));
            actions[index] = new WindowsServiceActionSnapshot(action.Type, action.DelayMilliseconds);
        }

        return new WindowsServiceFailureActionsSnapshot(
            native.ResetPeriodSeconds,
            ReadOptionalString(native.RebootMessage),
            ReadOptionalString(native.Command),
            actions);
    }

    private static string? ReadDescription(SafeServiceHandle service)
    {
        using var buffer = QueryConfig2(service, ServiceConfigDescription);
        var description = Marshal.PtrToStructure<ServiceDescription>(buffer.DangerousGetHandle());
        return ReadOptionalString(description.Description);
    }

    private static T ReadConfig2<T>(SafeServiceHandle service, uint level)
        where T : struct
    {
        using var buffer = QueryConfig2(service, level);
        return Marshal.PtrToStructure<T>(buffer.DangerousGetHandle());
    }

    private static SafeHGlobalHandle QueryPrimaryConfiguration(SafeServiceHandle service)
    {
        _ = QueryServiceConfig(service, IntPtr.Zero, 0, out var requiredBytes);
        if (Marshal.GetLastWin32Error() != ErrorInsufficientBuffer || requiredBytes == 0)
        {
            ThrowLastWin32("QueryServiceConfig(size)");
        }

        var buffer = new SafeHGlobalHandle(checked((int)requiredBytes));
        if (!QueryServiceConfig(
                service,
                buffer.DangerousGetHandle(),
                requiredBytes,
                out _))
        {
            buffer.Dispose();
            ThrowLastWin32("QueryServiceConfig");
        }

        return buffer;
    }

    private static SafeHGlobalHandle QueryConfig2(SafeServiceHandle service, uint level)
    {
        _ = QueryServiceConfig2(service, level, IntPtr.Zero, 0, out var requiredBytes);
        if (Marshal.GetLastWin32Error() != ErrorInsufficientBuffer || requiredBytes == 0)
        {
            ThrowLastWin32($"QueryServiceConfig2({level}, size)");
        }

        var buffer = new SafeHGlobalHandle(checked((int)requiredBytes));
        if (!QueryServiceConfig2(
                service,
                level,
                buffer.DangerousGetHandle(),
                requiredBytes,
                out _))
        {
            buffer.Dispose();
            ThrowLastWin32($"QueryServiceConfig2({level})");
        }

        return buffer;
    }

    private static uint ReadCurrentState(SafeServiceHandle service)
        => ReadStatusProcess(service).CurrentState;

    private static ServiceStatusProcess ReadStatusProcess(SafeServiceHandle service)
    {
        var size = checked((uint)Marshal.SizeOf<ServiceStatusProcess>());
        var buffer = Marshal.AllocHGlobal(checked((int)size));
        try
        {
            if (!QueryServiceStatusEx(
                    service,
                    ScStatusProcessInfo,
                    buffer,
                    size,
                    out _))
            {
                ThrowLastWin32("QueryServiceStatusEx");
            }

            return Marshal.PtrToStructure<ServiceStatusProcess>(buffer);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static void ChangeConfig2<T>(
        SafeServiceHandle service,
        uint level,
        T value)
        where T : struct
    {
        var buffer = Marshal.AllocHGlobal(Marshal.SizeOf<T>());
        try
        {
            Marshal.StructureToPtr(value, buffer, fDeleteOld: false);
            if (!ChangeServiceConfig2(service, level, buffer))
            {
                ThrowLastWin32($"ChangeServiceConfig2({level})");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static SafeServiceHandle OpenManager()
    {
        var manager = OpenSCManager(null, null, ScManagerConnect);
        if (manager.IsInvalid)
        {
            manager.Dispose();
            ThrowLastWin32("OpenSCManager");
        }

        return manager;
    }

    private static SafeServiceHandle OpenServiceOrThrow(
        SafeServiceHandle manager,
        uint access)
    {
        var service = OpenService(manager, ServiceName, access);
        if (service.IsInvalid)
        {
            service.Dispose();
            ThrowLastWin32("OpenService");
        }

        return service;
    }

    private static ServiceController? OpenExistingOrNull()
    {
        var controller = new ServiceController(ServiceName);
        try
        {
            _ = controller.Status;
            return controller;
        }
        catch (InvalidOperationException exception)
            when (exception.InnerException is Win32Exception
            {
                NativeErrorCode: ServiceDoesNotExist,
            })
        {
            controller.Dispose();
            return null;
        }
    }

    private static void RunSc(params string[] arguments)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "sc.exe"),
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("Could not launch the Service Control utility.");
        var output = process.StandardOutput.ReadToEnd();
        var error = process.StandardError.ReadToEnd();
        process.WaitForExit();
        if (process.ExitCode != 0)
        {
            var detail = string.IsNullOrWhiteSpace(error) ? output : error;
            throw new InvalidOperationException(
                $"Service Control failed with exit code {process.ExitCode}: {detail.Trim()}");
        }
    }

    private static string ReadRequiredString(IntPtr pointer, string field) =>
        Marshal.PtrToStringUni(pointer)
        ?? throw new InvalidDataException($"The SCM returned no {field}.");

    private static string? ReadOptionalString(IntPtr pointer) =>
        pointer == IntPtr.Zero ? null : Marshal.PtrToStringUni(pointer);

    private static string[] ReadMultiString(IntPtr pointer)
    {
        if (pointer == IntPtr.Zero)
        {
            return [];
        }

        var result = new List<string>();
        var cursor = pointer;
        while (true)
        {
            var value = Marshal.PtrToStringUni(cursor);
            if (string.IsNullOrEmpty(value))
            {
                return [.. result];
            }

            result.Add(value);
            if (result.Count > 128)
            {
                throw new InvalidDataException("The SCM returned too many dependencies.");
            }

            cursor = IntPtr.Add(cursor, checked((value.Length + 1) * sizeof(char)));
        }
    }

    private static string QuoteServiceBinaryPath(string fullPath) => $"\"{fullPath}\"";

    private static void ThrowLastWin32(string operation) =>
        throw new Win32Exception(
            Marshal.GetLastWin32Error(),
            $"{operation} failed for service {ServiceName}.");

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeServiceHandle OpenSCManager(
        string? machineName,
        string? databaseName,
        uint desiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeServiceHandle OpenService(
        SafeServiceHandle manager,
        string serviceName,
        uint desiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfig(
        SafeServiceHandle service,
        IntPtr serviceConfig,
        uint bufferSize,
        out uint bytesNeeded);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfig2(
        SafeServiceHandle service,
        uint infoLevel,
        IntPtr buffer,
        uint bufferSize,
        out uint bytesNeeded);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ChangeServiceConfig(
        SafeServiceHandle service,
        uint serviceType,
        uint startType,
        uint errorControl,
        string binaryPathName,
        string? loadOrderGroup,
        IntPtr tagId,
        IntPtr dependencies,
        string serviceStartName,
        string? password,
        string displayName);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ChangeServiceConfig2(
        SafeServiceHandle service,
        uint infoLevel,
        IntPtr info);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(
        SafeServiceHandle service,
        int infoLevel,
        IntPtr buffer,
        uint bufferSize,
        out uint bytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr serviceHandle);

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct NativeQueryServiceConfig
    {
        internal readonly uint ServiceType;
        internal readonly uint StartType;
        internal readonly uint ErrorControl;
        internal readonly IntPtr BinaryPathName;
        internal readonly IntPtr LoadOrderGroup;
        internal readonly uint TagId;
        internal readonly IntPtr Dependencies;
        internal readonly IntPtr ServiceStartName;
        internal readonly IntPtr DisplayName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private readonly record struct ServiceDescription(IntPtr Description);

    [StructLayout(LayoutKind.Sequential)]
    private readonly record struct ServiceDelayedAutoStartInfo(int DelayedAutoStart);

    [StructLayout(LayoutKind.Sequential)]
    private readonly record struct ServiceFailureActionsFlag(
        int FailureActionsOnNonCrashFailures);

    [StructLayout(LayoutKind.Sequential)]
    private readonly record struct ServiceFailureActions(
        uint ResetPeriodSeconds,
        IntPtr RebootMessage,
        IntPtr Command,
        uint ActionCount,
        IntPtr Actions);

    [StructLayout(LayoutKind.Sequential)]
    private readonly record struct ScAction(uint Type, uint DelayMilliseconds);

    [StructLayout(LayoutKind.Sequential)]
    private readonly struct ServiceStatusProcess
    {
        internal readonly uint ServiceType;
        internal readonly uint CurrentState;
        internal readonly uint ControlsAccepted;
        internal readonly uint Win32ExitCode;
        internal readonly uint ServiceSpecificExitCode;
        internal readonly uint CheckPoint;
        internal readonly uint WaitHint;
        internal readonly uint ProcessId;
        internal readonly uint ServiceFlags;
    }

    private sealed class SafeServiceHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private SafeServiceHandle()
            : base(ownsHandle: true)
        {
        }

        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }

    private sealed class SafeHGlobalHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        internal SafeHGlobalHandle(int byteCount)
            : base(ownsHandle: true)
        {
            SetHandle(Marshal.AllocHGlobal(byteCount));
        }

        protected override bool ReleaseHandle()
        {
            Marshal.FreeHGlobal(handle);
            return true;
        }
    }
}
