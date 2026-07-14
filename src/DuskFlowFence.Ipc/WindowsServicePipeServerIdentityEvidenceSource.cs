using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace DuskFlowFence.Ipc;

[SupportedOSPlatform("windows")]
public sealed class WindowsServicePipeServerIdentityEvidenceSource :
    IWindowsServicePipeServerIdentityEvidenceSource
{
    private const uint ProcessQueryLimitedInformation = 0x00001000;
    private const uint TokenQuery = 0x00000008;
    private const int TokenSessionId = 12;
    private const int ErrorAccessDenied = 5;
    private const int ErrorInsufficientBuffer = 122;
    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryConfig = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const int ScStatusProcessInfo = 0;
    private const uint ServiceRunning = 0x00000004;
    private const uint ServiceWin32OwnProcess = 0x00000010;
    private const int MaximumWindowsPathCharacters = 32_768;

    public async ValueTask<WindowsServicePipeServerIdentityEvidence> CaptureAsync(
        NamedPipeClientStream pipe,
        string serviceName,
        string expectedServiceExecutablePath,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedServiceExecutablePath);
        if (!pipe.IsConnected)
        {
            throw new InvalidOperationException(
                "The named-pipe server is not connected.");
        }

        cancellationToken.ThrowIfCancellationRequested();
        var pipeServerProcessId = ReadPipeServerProcessId(pipe);
        var pipeServerSessionId = ReadPipeServerSessionId(pipe);
        using var processHandle = OpenProcess(
            ProcessQueryLimitedInformation,
            inheritHandle: false,
            checked((uint)pipeServerProcessId));
        if (processHandle.IsInvalid)
        {
            ThrowLastWin32("OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)");
        }

        if (!ProcessIdToSessionId(
                checked((uint)pipeServerProcessId),
                out var rawProcessSessionId)
            || rawProcessSessionId > int.MaxValue)
        {
            ThrowLastWin32("ProcessIdToSessionId");
        }

        var processExecutablePath = QueryProcessExecutablePath(processHandle);
        var tokenIdentity = ReadProcessTokenIdentity(processHandle);
        var service = QueryServiceIdentity(serviceName);
        var installedBinary = await CaptureBinaryIdentityAsync(
            expectedServiceExecutablePath,
            cancellationToken).ConfigureAwait(false);
        var processBinary = await CaptureBinaryIdentityAsync(
            processExecutablePath,
            cancellationToken).ConfigureAwait(false);

        cancellationToken.ThrowIfCancellationRequested();
        var confirmedPipeServerProcessId = ReadPipeServerProcessId(pipe);
        if (confirmedPipeServerProcessId != pipeServerProcessId)
        {
            throw new InvalidOperationException(
                "The named-pipe server process changed during identity verification.");
        }

        return new WindowsServicePipeServerIdentityEvidence
        {
            PipeServerProcessId = pipeServerProcessId,
            ServiceProcessId = service.ProcessId,
            ServiceIsRunning = service.IsRunning,
            ServiceIsOwnProcess = service.IsOwnProcess,
            PipeServerSessionId = pipeServerSessionId,
            ProcessSessionId = checked((int)rawProcessSessionId),
            TokenIdentityState = tokenIdentity.State,
            TokenUserSid = tokenIdentity.UserSid,
            TokenSessionId = tokenIdentity.SessionId,
            ServiceAccountName = service.AccountName,
            ServiceConfiguredExecutablePath = service.ExecutablePath,
            ProcessExecutablePath = Path.GetFullPath(processExecutablePath),
            InstalledCanonicalExecutablePath = installedBinary.CanonicalPath,
            ProcessCanonicalExecutablePath = processBinary.CanonicalPath,
            InstalledExecutableSha256 = installedBinary.Sha256,
            ProcessExecutableSha256 = processBinary.Sha256,
        };
    }

    private static int ReadPipeServerProcessId(NamedPipeClientStream pipe)
    {
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var rawProcessId)
            || rawProcessId is 0 or > int.MaxValue)
        {
            ThrowLastWin32("GetNamedPipeServerProcessId");
        }

        return checked((int)rawProcessId);
    }

    private static int ReadPipeServerSessionId(NamedPipeClientStream pipe)
    {
        if (!GetNamedPipeServerSessionId(pipe.SafePipeHandle, out var rawSessionId)
            || rawSessionId > int.MaxValue)
        {
            ThrowLastWin32("GetNamedPipeServerSessionId");
        }

        return checked((int)rawSessionId);
    }

    private static ProcessTokenIdentity ReadProcessTokenIdentity(
        SafeProcessHandle processHandle)
    {
        if (!OpenProcessToken(processHandle, TokenQuery, out var tokenHandle))
        {
            var error = Marshal.GetLastWin32Error();
            if (error == ErrorAccessDenied)
            {
                return new(
                    WindowsProcessTokenIdentityState.AccessDenied,
                    UserSid: null,
                    SessionId: null);
            }

            throw new Win32Exception(
                error,
                "OpenProcessToken(TOKEN_QUERY) failed for the pipe server.");
        }

        using (tokenHandle)
        {
            if (!GetTokenInformation(
                    tokenHandle,
                    TokenSessionId,
                    out var rawSessionId,
                    sizeof(uint),
                    out var requiredBytes))
            {
                ThrowLastWin32("GetTokenInformation(TokenSessionId)");
            }

            if (requiredBytes != sizeof(uint) || rawSessionId > int.MaxValue)
            {
                throw new InvalidOperationException(
                    "The pipe server token returned an invalid session identifier.");
            }

            WindowsIdentity identity;
            try
            {
                identity = new WindowsIdentity(tokenHandle.DangerousGetHandle());
            }
            catch (Exception exception) when (
                exception is ArgumentException
                    or SecurityException
                    or UnauthorizedAccessException)
            {
                throw new InvalidOperationException(
                    "The pipe server token could not be materialized as a Windows identity.",
                    exception);
            }

            using (identity)
            {
                var sid = identity.User
                    ?? throw new InvalidOperationException(
                        "The pipe server process token did not contain a user SID.");
                return new(
                    WindowsProcessTokenIdentityState.Verified,
                    sid.Value,
                    checked((int)rawSessionId));
            }
        }
    }

    private static ServiceIdentity QueryServiceIdentity(string serviceName)
    {
        using var manager = OpenSCManager(
            machineName: null,
            databaseName: null,
            ScManagerConnect);
        if (manager.IsInvalid)
        {
            ThrowLastWin32("OpenSCManager(SC_MANAGER_CONNECT)");
        }

        using var service = OpenService(
            manager,
            serviceName,
            ServiceQueryConfig | ServiceQueryStatus);
        if (service.IsInvalid)
        {
            ThrowLastWin32("OpenService(SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS)");
        }

        var status = ReadServiceStatus(service);
        var configuration = ReadServiceConfiguration(service);
        return new(
            checked((int)status.ProcessId),
            status.CurrentState == ServiceRunning,
            status.ServiceType == ServiceWin32OwnProcess,
            ParseConfiguredExecutablePath(configuration.BinaryPathName),
            configuration.ServiceStartName);
    }

    private static ServiceStatusProcess ReadServiceStatus(SafeServiceHandle service)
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
                ThrowLastWin32("QueryServiceStatusEx(SC_STATUS_PROCESS_INFO)");
            }

            return Marshal.PtrToStructure<ServiceStatusProcess>(buffer);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static ServiceConfiguration ReadServiceConfiguration(
        SafeServiceHandle service)
    {
        _ = QueryServiceConfig(service, IntPtr.Zero, 0, out var bytesNeeded);
        var initialError = Marshal.GetLastWin32Error();
        if (bytesNeeded == 0 || initialError != ErrorInsufficientBuffer)
        {
            throw new Win32Exception(
                initialError,
                "QueryServiceConfig could not size the service configuration.");
        }

        var buffer = Marshal.AllocHGlobal(checked((int)bytesNeeded));
        try
        {
            if (!QueryServiceConfig(service, buffer, bytesNeeded, out _))
            {
                ThrowLastWin32("QueryServiceConfig");
            }

            var configuration = Marshal.PtrToStructure<NativeQueryServiceConfig>(buffer);
            var binaryPath = Marshal.PtrToStringUni(configuration.BinaryPathName)
                ?? throw new InvalidDataException(
                    "The SCM returned no service executable path.");
            var accountName = Marshal.PtrToStringUni(configuration.ServiceStartName)
                ?? throw new InvalidDataException(
                    "The SCM returned no service account name.");
            return new(binaryPath, accountName);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static string ParseConfiguredExecutablePath(string configuredPath)
    {
        var trimmed = configuredPath.Trim();
        if (trimmed.Length == 0)
        {
            throw new InvalidDataException(
                "The SCM service executable path is empty.");
        }

        if (trimmed[0] != '"')
        {
            return Path.GetFullPath(trimmed);
        }

        var closingQuote = trimmed.IndexOf('"', 1);
        if (closingQuote <= 1
            || !string.IsNullOrWhiteSpace(trimmed[(closingQuote + 1)..]))
        {
            throw new InvalidDataException(
                "The SCM service executable path contains arguments or malformed quoting.");
        }

        return Path.GetFullPath(trimmed[1..closingQuote]);
    }

    private static string QueryProcessExecutablePath(SafeProcessHandle processHandle)
    {
        var buffer = new char[MaximumWindowsPathCharacters];
        var length = checked((uint)buffer.Length);
        if (!QueryFullProcessImageName(
                processHandle,
                flags: 0,
                buffer,
                ref length))
        {
            ThrowLastWin32("QueryFullProcessImageName");
        }

        if (length == 0 || length >= MaximumWindowsPathCharacters)
        {
            throw new InvalidOperationException(
                "The pipe server process returned an invalid executable path.");
        }

        return Path.GetFullPath(new string(buffer, 0, checked((int)length)));
    }

    private static async ValueTask<BinaryIdentity> CaptureBinaryIdentityAsync(
        string executablePath,
        CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(
            Path.GetFullPath(executablePath),
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read | FileShare.Delete,
            bufferSize: 64 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        var canonicalPath = GetCanonicalPath(stream.SafeFileHandle);
        var hash = await SHA256.HashDataAsync(stream, cancellationToken)
            .ConfigureAwait(false);
        try
        {
            return new(canonicalPath, Convert.ToHexString(hash));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hash);
        }
    }

    private static string GetCanonicalPath(SafeFileHandle fileHandle)
    {
        var buffer = new char[MaximumWindowsPathCharacters];
        var length = GetFinalPathNameByHandle(
            fileHandle,
            buffer,
            checked((uint)buffer.Length),
            fileNameNormalized: 0);
        if (length == 0 || length >= buffer.Length)
        {
            ThrowLastWin32("GetFinalPathNameByHandle");
        }

        var path = new string(buffer, 0, checked((int)length));
        const string uncPrefix = @"\\?\UNC\";
        const string extendedPrefix = @"\\?\";
        if (path.StartsWith(uncPrefix, StringComparison.OrdinalIgnoreCase))
        {
            path = @"\\" + path[uncPrefix.Length..];
        }
        else if (path.StartsWith(extendedPrefix, StringComparison.OrdinalIgnoreCase))
        {
            path = path[extendedPrefix.Length..];
        }

        return Path.GetFullPath(path);
    }

    private static void ThrowLastWin32(string operation)
    {
        var error = Marshal.GetLastWin32Error();
        throw new Win32Exception(error, $"{operation} failed (Win32 {error}).");
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(
        SafePipeHandle pipe,
        out uint serverProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerSessionId(
        SafePipeHandle pipe,
        out uint serverSessionId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(
        uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandle,
        uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ProcessIdToSessionId(
        uint processId,
        out uint sessionId);

    [DllImport(
        "kernel32.dll",
        EntryPoint = "QueryFullProcessImageNameW",
        CharSet = CharSet.Unicode,
        SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageName(
        SafeProcessHandle process,
        uint flags,
        [Out] char[] executableName,
        ref uint size);

    [DllImport(
        "kernel32.dll",
        EntryPoint = "GetFinalPathNameByHandleW",
        CharSet = CharSet.Unicode,
        SetLastError = true)]
    private static extern uint GetFinalPathNameByHandle(
        SafeFileHandle file,
        [Out] char[] filePath,
        uint filePathCharacters,
        uint fileNameNormalized);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(
        SafeProcessHandle processHandle,
        uint desiredAccess,
        out SafeAccessTokenHandle tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(
        SafeAccessTokenHandle tokenHandle,
        int tokenInformationClass,
        out uint tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);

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

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(
        SafeServiceHandle service,
        int infoLevel,
        IntPtr buffer,
        uint bufferSize,
        out uint bytesNeeded);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfig(
        SafeServiceHandle service,
        IntPtr serviceConfig,
        uint bufferSize,
        out uint bytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr serviceHandle);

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

    private sealed class SafeServiceHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private SafeServiceHandle()
            : base(ownsHandle: true)
        {
        }

        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }

    private sealed record ProcessTokenIdentity(
        WindowsProcessTokenIdentityState State,
        string? UserSid,
        int? SessionId);

    private sealed record ServiceIdentity(
        int ProcessId,
        bool IsRunning,
        bool IsOwnProcess,
        string ExecutablePath,
        string AccountName);

    private sealed record ServiceConfiguration(
        string BinaryPathName,
        string ServiceStartName);

    private sealed record BinaryIdentity(string CanonicalPath, string Sha256);
}
