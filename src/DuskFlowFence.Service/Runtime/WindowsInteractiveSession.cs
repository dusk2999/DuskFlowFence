using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace DuskFlowFence.Service.Runtime;

public sealed record InteractiveUserSession(
    int SessionId,
    SecurityIdentifier UserSid,
    string AccountName);

public interface IInteractiveUserSessionResolver
{
    InteractiveUserSession ResolveActive();
}

[SupportedOSPlatform("windows")]
public sealed partial class WindowsInteractiveUserSessionResolver :
    IInteractiveUserSessionResolver
{
    public InteractiveUserSession ResolveActive()
    {
        var sessionId = NativeMethods.WTSGetActiveConsoleSessionId();
        if (sessionId == uint.MaxValue
            || !NativeMethods.WTSQueryUserToken(sessionId, out var token))
        {
            throw new InvalidOperationException(
                "No active interactive Windows session token is available.",
                new Win32Exception(Marshal.GetLastPInvokeError()));
        }

        using (token)
        {
            return WindowsIdentity.RunImpersonated(token, () =>
            {
                using var identity = WindowsIdentity.GetCurrent(
                    TokenAccessLevels.Query);
                var sid = identity.User
                    ?? throw new InvalidOperationException(
                        "The active interactive identity has no user SID.");
                return new InteractiveUserSession(
                    checked((int)sessionId),
                    sid,
                    identity.Name);
            });
        }
    }

    internal static SafeAccessTokenHandle OpenActiveToken(int expectedSessionId)
    {
        var activeSessionId = NativeMethods.WTSGetActiveConsoleSessionId();
        if (activeSessionId == uint.MaxValue
            || activeSessionId != checked((uint)expectedSessionId)
            || !NativeMethods.WTSQueryUserToken(activeSessionId, out var token))
        {
            throw new InvalidOperationException(
                "The interactive session changed before its token was opened.",
                new Win32Exception(Marshal.GetLastPInvokeError()));
        }

        return token;
    }

    private static partial class NativeMethods
    {
        [LibraryImport("kernel32.dll")]
        internal static partial uint WTSGetActiveConsoleSessionId();

        [LibraryImport("wtsapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool WTSQueryUserToken(
            uint sessionId,
            out SafeAccessTokenHandle token);
    }
}

public sealed record ClientApplicationIdentityResult(
    bool Verified,
    string ReasonCode,
    string? ExecutablePath);

public interface IClientApplicationIdentityVerifier
{
    ValueTask<ClientApplicationIdentityResult> VerifyAsync(
        int processId,
        CancellationToken cancellationToken = default);
}

[SupportedOSPlatform("windows")]
public sealed class WindowsClientApplicationIdentityVerifier :
    IClientApplicationIdentityVerifier
{
    private readonly string _trustedExecutablePath;
    private readonly string _trustedSha256;

    public WindowsClientApplicationIdentityVerifier(string trustedExecutablePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(trustedExecutablePath);
        _trustedExecutablePath = RequireRegularApp(trustedExecutablePath);
        _trustedSha256 = Convert.ToHexString(
            System.Security.Cryptography.SHA256.HashData(
                File.ReadAllBytes(_trustedExecutablePath)));
    }

    public async ValueTask<ClientApplicationIdentityResult> VerifyAsync(
        int processId,
        CancellationToken cancellationToken = default)
    {
        if (processId <= 0)
        {
            return new(false, "ipc.app.invalid-pid", null);
        }

        string? actualPath;
        try
        {
            using var process = Process.GetProcessById(processId);
            actualPath = process.MainModule?.FileName;
        }
        catch (Exception exception) when (
            exception is ArgumentException
                or InvalidOperationException
                or Win32Exception
                or NotSupportedException)
        {
            return new(false, "ipc.app.process-unavailable", null);
        }

        if (actualPath is null
            || !string.Equals(
                Path.GetFullPath(actualPath),
                _trustedExecutablePath,
                StringComparison.OrdinalIgnoreCase)
            || (File.GetAttributes(actualPath) & FileAttributes.ReparsePoint) != 0)
        {
            return new(false, "ipc.app.path-mismatch", actualPath);
        }

        var actualHash = await global::DuskFlowFence.V2rayN.Abstractions.Supervision.CoreFileHash
            .Sha256Async(actualPath, cancellationToken).ConfigureAwait(false);
        return System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
            Convert.FromHexString(actualHash),
            Convert.FromHexString(_trustedSha256))
            ? new(true, "ipc.app.path-and-hash-verified", actualPath)
            : new(false, "ipc.app.hash-mismatch", actualPath);
    }

    private static string RequireRegularApp(string path)
    {
        var fullPath = Path.GetFullPath(path);
        if (!Path.IsPathFullyQualified(fullPath)
            || !string.Equals(
                Path.GetFileName(fullPath),
                "DuskFlowFence.App.exe",
                StringComparison.OrdinalIgnoreCase)
            || !File.Exists(fullPath)
            || (File.GetAttributes(fullPath) & FileAttributes.ReparsePoint) != 0)
        {
            throw new ArgumentException(
                "The trusted UI application path is invalid.",
                nameof(path));
        }

        return fullPath;
    }
}
