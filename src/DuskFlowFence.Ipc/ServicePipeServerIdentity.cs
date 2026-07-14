using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security;
using System.Security.Cryptography;

namespace DuskFlowFence.Ipc;

public sealed record ServicePipeServerIdentityVerificationResult(
    bool Verified,
    string ReasonCode);

public interface IServicePipeServerIdentityVerifier
{
    ValueTask<ServicePipeServerIdentityVerificationResult> VerifyAsync(
        NamedPipeClientStream pipe,
        CancellationToken cancellationToken = default);
}

public enum WindowsProcessTokenIdentityState
{
    Verified,
    AccessDenied,
}

public sealed record WindowsServicePipeServerIdentityEvidence
{
    public required int PipeServerProcessId { get; init; }

    public required int ServiceProcessId { get; init; }

    public required bool ServiceIsRunning { get; init; }

    public required bool ServiceIsOwnProcess { get; init; }

    public required int PipeServerSessionId { get; init; }

    public required int ProcessSessionId { get; init; }

    public required WindowsProcessTokenIdentityState TokenIdentityState { get; init; }

    public string? TokenUserSid { get; init; }

    public int? TokenSessionId { get; init; }

    public required string ServiceAccountName { get; init; }

    public required string ServiceConfiguredExecutablePath { get; init; }

    public required string ProcessExecutablePath { get; init; }

    public required string InstalledCanonicalExecutablePath { get; init; }

    public required string ProcessCanonicalExecutablePath { get; init; }

    public required string InstalledExecutableSha256 { get; init; }

    public required string ProcessExecutableSha256 { get; init; }
}

public interface IWindowsServicePipeServerIdentityEvidenceSource
{
    ValueTask<WindowsServicePipeServerIdentityEvidence> CaptureAsync(
        NamedPipeClientStream pipe,
        string serviceName,
        string expectedServiceExecutablePath,
        CancellationToken cancellationToken = default);
}

public static class ServicePipeServerIdentityPolicy
{
    private const string LocalSystemSid = "S-1-5-18";
    private const string LocalSystemServiceAccount = "LocalSystem";

    public static ServicePipeServerIdentityVerificationResult Evaluate(
        WindowsServicePipeServerIdentityEvidence evidence,
        string expectedServiceExecutablePath)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        var expectedPath = NormalizePath(expectedServiceExecutablePath);

        if (evidence.PipeServerProcessId <= 0
            || evidence.ServiceProcessId != evidence.PipeServerProcessId)
        {
            return Rejected("ipc.server-identity.scm-pid-mismatch");
        }

        if (!evidence.ServiceIsRunning)
        {
            return Rejected("ipc.server-identity.scm-not-running");
        }

        if (!evidence.ServiceIsOwnProcess)
        {
            return Rejected("ipc.server-identity.service-type-mismatch");
        }

        if (evidence.PipeServerSessionId != 0)
        {
            return Rejected("ipc.server-identity.pipe-session-mismatch");
        }

        if (evidence.ProcessSessionId != 0)
        {
            return Rejected("ipc.server-identity.process-session-mismatch");
        }

        if (!string.Equals(
                evidence.ServiceAccountName,
                LocalSystemServiceAccount,
                StringComparison.OrdinalIgnoreCase))
        {
            return Rejected("ipc.server-identity.service-account-mismatch");
        }

        if (!PathsEqual(evidence.ServiceConfiguredExecutablePath, expectedPath))
        {
            return Rejected("ipc.server-identity.service-path-mismatch");
        }

        if (!PathsEqual(evidence.ProcessExecutablePath, expectedPath))
        {
            return Rejected("ipc.server-identity.process-path-mismatch");
        }

        if (!PathsEqual(evidence.InstalledCanonicalExecutablePath, expectedPath)
            || !PathsEqual(
                evidence.InstalledCanonicalExecutablePath,
                evidence.ProcessCanonicalExecutablePath))
        {
            return Rejected("ipc.server-identity.canonical-path-mismatch");
        }

        if (!HashesEqual(
                evidence.InstalledExecutableSha256,
                evidence.ProcessExecutableSha256))
        {
            return Rejected("ipc.server-identity.binary-hash-mismatch");
        }

        switch (evidence.TokenIdentityState)
        {
            case WindowsProcessTokenIdentityState.Verified:
                if (!string.Equals(
                        evidence.TokenUserSid,
                        LocalSystemSid,
                        StringComparison.Ordinal))
                {
                    return Rejected("ipc.server-identity.token-sid-mismatch");
                }

                if (evidence.TokenSessionId != 0)
                {
                    return Rejected("ipc.server-identity.token-session-mismatch");
                }

                break;
            case WindowsProcessTokenIdentityState.AccessDenied:
                if (evidence.TokenUserSid is not null || evidence.TokenSessionId is not null)
                {
                    return Rejected("ipc.server-identity.token-evidence-invalid");
                }

                break;
            default:
                return Rejected("ipc.server-identity.token-evidence-invalid");
        }

        return new(true, "ipc.server-identity.verified");
    }

    private static ServicePipeServerIdentityVerificationResult Rejected(
        string reasonCode) => new(false, reasonCode);

    private static bool PathsEqual(string left, string right)
    {
        try
        {
            return string.Equals(
                NormalizePath(left),
                NormalizePath(right),
                StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception exception) when (
            exception is ArgumentException
                or NotSupportedException
                or PathTooLongException)
        {
            return false;
        }
    }

    private static string NormalizePath(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (!Path.IsPathFullyQualified(path))
        {
            throw new ArgumentException(
                "The service executable path must be fully qualified.",
                nameof(path));
        }

        return Path.GetFullPath(path)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    }

    private static bool HashesEqual(string left, string right)
    {
        byte[] leftBytes = [];
        byte[] rightBytes = [];
        try
        {
            leftBytes = Convert.FromHexString(left);
            rightBytes = Convert.FromHexString(right);
            return leftBytes.Length == SHA256.HashSizeInBytes
                && rightBytes.Length == SHA256.HashSizeInBytes
                && CryptographicOperations.FixedTimeEquals(leftBytes, rightBytes);
        }
        catch (FormatException)
        {
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(leftBytes);
            CryptographicOperations.ZeroMemory(rightBytes);
        }
    }
}

[SupportedOSPlatform("windows")]
public sealed class WindowsServicePipeServerIdentityVerifier :
    IServicePipeServerIdentityVerifier
{
    private const string ServiceExecutableName = "DuskFlowFence.Service.exe";
    private readonly string _expectedServiceExecutablePath;
    private readonly string _serviceName;
    private readonly IWindowsServicePipeServerIdentityEvidenceSource _evidenceSource;

    public WindowsServicePipeServerIdentityVerifier(string expectedServiceExecutablePath)
        : this(
            expectedServiceExecutablePath,
            IpcProtocol.ServiceName,
            new WindowsServicePipeServerIdentityEvidenceSource())
    {
    }

    public WindowsServicePipeServerIdentityVerifier(
        string expectedServiceExecutablePath,
        string serviceName,
        IWindowsServicePipeServerIdentityEvidenceSource evidenceSource)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedServiceExecutablePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        if (!Path.IsPathFullyQualified(expectedServiceExecutablePath))
        {
            throw new ArgumentException(
                "The expected service executable path must be fully qualified.",
                nameof(expectedServiceExecutablePath));
        }

        _expectedServiceExecutablePath = Path.GetFullPath(expectedServiceExecutablePath);
        if (!string.Equals(
                Path.GetFileName(_expectedServiceExecutablePath),
                ServiceExecutableName,
                StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                $"The expected service executable must be {ServiceExecutableName}.",
                nameof(expectedServiceExecutablePath));
        }

        _serviceName = serviceName;
        _evidenceSource = evidenceSource
            ?? throw new ArgumentNullException(nameof(evidenceSource));
    }

    public async ValueTask<ServicePipeServerIdentityVerificationResult> VerifyAsync(
        NamedPipeClientStream pipe,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        if (!pipe.IsConnected)
        {
            return new(false, "ipc.server-identity.pipe-not-connected");
        }

        try
        {
            var evidence = await _evidenceSource.CaptureAsync(
                pipe,
                _serviceName,
                _expectedServiceExecutablePath,
                cancellationToken).ConfigureAwait(false);
            return ServicePipeServerIdentityPolicy.Evaluate(
                evidence,
                _expectedServiceExecutablePath);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is ArgumentException
                or Win32Exception
                or CryptographicException
                or IOException
                or InvalidOperationException
                or NotSupportedException
                or SecurityException
                or UnauthorizedAccessException)
        {
            return new(false, "ipc.server-identity.capture-failed");
        }
    }
}
