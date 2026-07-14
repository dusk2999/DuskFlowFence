using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace DuskFlowFence.Ipc;

public sealed record WindowsPipeClientIdentity(
    int ProcessId,
    int WindowsSessionId,
    string UserSid,
    string AccountName);

public sealed class NamedPipeServerOwnershipException : IOException
{
    public NamedPipeServerOwnershipException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

[SupportedOSPlatform("windows")]
public static partial class WindowsNamedPipeSecurity
{
    private const int BufferBytes = 64 * 1024;

    public static NamedPipeServerStream CreateServer(
        string pipeName,
        SecurityIdentifier interactiveUserSid)
    {
        ValidatePipeName(pipeName);
        ValidateInteractiveUserSid(interactiveUserSid);

        var system = new SecurityIdentifier(
            WellKnownSidType.LocalSystemSid,
            domainSid: null);
        var administrators = new SecurityIdentifier(
            WellKnownSidType.BuiltinAdministratorsSid,
            domainSid: null);
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(
            system,
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            administrators,
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            interactiveUserSid,
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));

        try
        {
            return NamedPipeServerStreamAcl.Create(
                pipeName,
                PipeDirection.InOut,
                maxNumberOfServerInstances: 1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous
                    | PipeOptions.WriteThrough
                    | PipeOptions.FirstPipeInstance,
                BufferBytes,
                BufferBytes,
                security,
                HandleInheritability.None,
                (PipeAccessRights)0);
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException)
        {
            throw new NamedPipeServerOwnershipException(
                "The service could not acquire first-instance ownership of its named pipe.",
                exception);
        }
    }

    public static NamedPipeClientStream CreateClient(string pipeName)
    {
        ValidatePipeName(pipeName);
        return new NamedPipeClientStream(
            serverName: ".",
            pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.WriteThrough,
            TokenImpersonationLevel.Identification);
    }

    public static WindowsPipeClientIdentity GetConnectedClientIdentity(
        NamedPipeServerStream pipe)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        if (!pipe.IsConnected)
        {
            throw new InvalidOperationException("The named-pipe client is not connected.");
        }

        if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var rawProcessId)
            || rawProcessId is 0 or > int.MaxValue)
        {
            throw new InvalidOperationException(
                $"Unable to identify the named-pipe client process (Win32 {Marshal.GetLastPInvokeError()}).");
        }

        var processId = checked((int)rawProcessId);
        using var processHandle = OpenProcess(
            ProcessQueryLimitedInformation,
            inheritHandle: false,
            rawProcessId);
        if (processHandle.IsInvalid)
        {
            var error = Marshal.GetLastPInvokeError();
            throw CreateWin32IdentityFailure(
                "OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)",
                error);
        }

        if (!OpenProcessToken(
                processHandle,
                TokenQuery,
                out var tokenHandle))
        {
            var error = Marshal.GetLastPInvokeError();
            throw CreateWin32IdentityFailure(
                "OpenProcessToken(TOKEN_QUERY)",
                error);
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
                var error = Marshal.GetLastPInvokeError();
                throw CreateWin32IdentityFailure(
                    "GetTokenInformation(TokenSessionId)",
                    error);
            }

            if (requiredBytes != sizeof(uint) || rawSessionId > int.MaxValue)
            {
                throw new InvalidOperationException(
                    "The named-pipe client token returned an invalid Windows session identifier.");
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
                    "The named-pipe client process token could not be materialized as a Windows identity.",
                    exception);
            }

            using (identity)
            {
                var sid = identity.User
                    ?? throw new InvalidOperationException(
                        "The named-pipe client process token did not contain a user SID.");
                var accountName = TryGetAccountName(identity) ?? sid.Value;
                return new WindowsPipeClientIdentity(
                    processId,
                    checked((int)rawSessionId),
                    sid.Value,
                    accountName);
            }
        }
    }

    private static string? TryGetAccountName(WindowsIdentity identity)
    {
        try
        {
            return string.IsNullOrWhiteSpace(identity.Name)
                ? null
                : identity.Name;
        }
        catch (Exception exception) when (
            exception is IdentityNotMappedException
                or SystemException
                or UnauthorizedAccessException)
        {
            // The SID read from the process token is authoritative. Account-name
            // lookup is display-only and may legitimately be unavailable offline.
            return null;
        }
    }

    private static InvalidOperationException CreateWin32IdentityFailure(
        string operation,
        int error)
    {
        var win32 = new Win32Exception(error);
        return new InvalidOperationException(
            $"Unable to identify the named-pipe client process: {operation} failed "
            + $"(Win32 {error}: {win32.Message}).",
            win32);
    }

    public static bool MatchesHello(
        WindowsPipeClientIdentity actual,
        ClientHello claimed)
    {
        ArgumentNullException.ThrowIfNull(actual);
        ArgumentNullException.ThrowIfNull(claimed);
        return actual.ProcessId == claimed.ProcessId
            && actual.WindowsSessionId == claimed.WindowsSessionId
            && string.Equals(actual.UserSid, claimed.UserSid, StringComparison.Ordinal);
    }

    private static void ValidatePipeName(string pipeName)
    {
        if (string.IsNullOrWhiteSpace(pipeName)
            || pipeName.Length > 128
            || pipeName.Any(char.IsControl)
            || pipeName.Contains('\\', StringComparison.Ordinal)
            || pipeName.Contains('/', StringComparison.Ordinal))
        {
            throw new ArgumentException("The named-pipe name is invalid.", nameof(pipeName));
        }
    }

    private static void ValidateInteractiveUserSid(SecurityIdentifier sid)
    {
        ArgumentNullException.ThrowIfNull(sid);
        var forbidden = new[]
        {
            WellKnownSidType.WorldSid,
            WellKnownSidType.AnonymousSid,
            WellKnownSidType.NetworkSid,
        };
        if (forbidden.Any(type => sid.IsWellKnown(type)))
        {
            throw new ArgumentException(
                "A broad or network identity cannot own the UI pipe.",
                nameof(sid));
        }
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeClientProcessId(
        SafePipeHandle pipe,
        out uint clientProcessId);

    private const uint ProcessQueryLimitedInformation = 0x00001000;
    private const uint TokenQuery = 0x00000008;
    private const int TokenSessionId = 12;

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial SafeProcessHandle OpenProcess(
        uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandle,
        uint processId);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(
        SafeProcessHandle processHandle,
        uint desiredAccess,
        out SafeAccessTokenHandle tokenHandle);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTokenInformation(
        SafeAccessTokenHandle tokenHandle,
        int tokenInformationClass,
        out uint tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);
}
