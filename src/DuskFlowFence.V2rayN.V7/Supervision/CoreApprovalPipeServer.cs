using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using DuskFlowFence.V2rayN.Abstractions.Supervision;
using Microsoft.Win32.SafeHandles;

namespace DuskFlowFence.V2rayN.V7.Supervision;

public sealed class CoreApprovalServerSession
{
    public CoreApprovalServerSession(
        CoreShimSessionSettings settings,
        string expectedShimPath,
        SecurityIdentifier allowedClientSid,
        TimeSpan connectionTimeout,
        TimeSpan approvalLifetime)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedShimPath);
        ArgumentNullException.ThrowIfNull(allowedClientSid);

        if (connectionTimeout <= TimeSpan.Zero || connectionTimeout > TimeSpan.FromMinutes(1))
        {
            throw new ArgumentOutOfRangeException(nameof(connectionTimeout));
        }

        if (approvalLifetime <= TimeSpan.Zero || approvalLifetime > TimeSpan.FromSeconds(30))
        {
            throw new ArgumentOutOfRangeException(nameof(approvalLifetime));
        }

        Settings = settings;
        ExpectedShimPath = Path.GetFullPath(expectedShimPath);
        AllowedClientSid = allowedClientSid;
        ConnectionTimeout = connectionTimeout;
        ApprovalLifetime = approvalLifetime;
    }

    public CoreShimSessionSettings Settings { get; }

    public string ExpectedShimPath { get; }

    public SecurityIdentifier AllowedClientSid { get; }

    public TimeSpan ConnectionTimeout { get; }

    public TimeSpan ApprovalLifetime { get; }
}

[SupportedOSPlatform("windows")]
public sealed class CoreApprovalPipeServer
{
    private readonly CoreApprovalServerSession session;
    private readonly ICoreLaunchApprovalProvider approvalProvider;
    private readonly Func<int, IServiceLifetimeBinding> bindServiceLifetime;
    private int _used;

    public CoreApprovalPipeServer(
        CoreApprovalServerSession session,
        ICoreLaunchApprovalProvider approvalProvider)
        : this(
            session,
            approvalProvider,
            static processId => WindowsServiceLifetimeJob.CreateAndAssign(processId))
    {
    }

    internal CoreApprovalPipeServer(
        CoreApprovalServerSession session,
        ICoreLaunchApprovalProvider approvalProvider,
        Func<int, IServiceLifetimeBinding> bindServiceLifetime)
    {
        this.session = session ?? throw new ArgumentNullException(nameof(session));
        this.approvalProvider = approvalProvider ?? throw new ArgumentNullException(nameof(approvalProvider));
        this.bindServiceLifetime = bindServiceLifetime ?? throw new ArgumentNullException(nameof(bindServiceLifetime));
    }

    public async Task<CoreLaunchApproval> ApproveOnceAsync(CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref _used, 1) != 0)
        {
            throw new CoreSupervisionException("approval_already_consumed", "This core approval pipe has already been consumed.");
        }

        using var server = CreateServer();
        using var handshakeTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        handshakeTimeout.CancelAfter(session.ConnectionTimeout);

        try
        {
            await server.WaitForConnectionAsync(handshakeTimeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException exception) when (!cancellationToken.IsCancellationRequested)
        {
            throw new CoreSupervisionException("approval_timeout", "No supervised core connected before the approval deadline.", exception);
        }

        var request = await CoreApprovalWireCodec.ReadAsync<CoreLaunchRequest>(
            server,
            session.Settings.SessionKey,
            handshakeTimeout.Token).ConfigureAwait(false);

        var requestError = await ValidateRequestAsync(server, request, handshakeTimeout.Token).ConfigureAwait(false);
        IServiceLifetimeBinding? lifetimeJob = null;
        if (requestError is null)
        {
            try
            {
                lifetimeJob = bindServiceLifetime(request.ProcessIdentity.ProcessId);
            }
            catch (Exception exception) when (exception is
                ArgumentException or
                InvalidOperationException or
                System.ComponentModel.Win32Exception)
            {
                requestError = "service_lifetime_job_failed";
            }
        }

        using (lifetimeJob)
        {
            CoreLaunchApproval response;
            if (requestError is not null)
            {
                response = CoreLaunchApproval.Denied(request, requestError);
            }
            else
            {
                var decision = await approvalProvider.ApproveAsync(request, handshakeTimeout.Token).ConfigureAwait(false);
                response = decision.Approved
                    ? await CreateApprovedResponseAsync(request, decision, handshakeTimeout.Token).ConfigureAwait(false)
                    : CoreLaunchApproval.Denied(request, decision.ErrorCode ?? "approval_denied");
            }

            await CoreApprovalWireCodec.WriteAsync(
                server,
                response,
                session.Settings.SessionKey,
                handshakeTimeout.Token).ConfigureAwait(false);

            // After the authenticated decision, this pipe becomes a lifetime
            // tether. The CoreShim keeps it open while the real core exists. A
            // Service stop/crash closes the server handle and causes the Shim to
            // cancel its kill-on-close job before dynamic WFP filters disappear.
            handshakeTimeout.CancelAfter(Timeout.InfiniteTimeSpan);
            var marker = new byte[1];
            var clientDisconnected = false;
            try
            {
                _ = await server.ReadAsync(marker, cancellationToken).ConfigureAwait(false);
                clientDisconnected = true;
            }
            catch (IOException)
            {
                // The client exited or disconnected normally.
                clientDisconnected = true;
            }

            if (clientDisconnected && lifetimeJob is not null)
            {
                using var exitGrace = CancellationTokenSource.CreateLinkedTokenSource(
                    cancellationToken);
                exitGrace.CancelAfter(TimeSpan.FromSeconds(10));
                try
                {
                    // Let a normally disconnecting CoreShim return its real core
                    // exit code. If it stalls, closing the job below still kills
                    // the complete tree. Service cancellation is never swallowed.
                    await lifetimeJob.WaitForRootExitAsync(exitGrace.Token)
                        .ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                }
            }

            return response;
        }
    }

    private NamedPipeServerStream CreateServer()
    {
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            session.AllowedClientSid,
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));

        return NamedPipeServerStreamAcl.Create(
            session.Settings.PipeName,
            PipeDirection.InOut,
            maxNumberOfServerInstances: 1,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous
                | PipeOptions.WriteThrough
                | PipeOptions.FirstPipeInstance,
            inBufferSize: CoreApprovalWireCodec.MaximumPayloadBytes,
            outBufferSize: CoreApprovalWireCodec.MaximumPayloadBytes,
            security,
            HandleInheritability.None,
            PipeAccessRights.ChangePermissions);
    }

    private async Task<string?> ValidateRequestAsync(
        NamedPipeServerStream server,
        CoreLaunchRequest request,
        CancellationToken cancellationToken)
    {
        if (request.ProtocolVersion != CoreSupervisionProtocol.Version)
        {
            return "protocol_version_mismatch";
        }

        if (request.Generation != session.Settings.Generation
            || request.CoreKind != session.Settings.CoreKind
            || !string.Equals(request.V2rayNVersion, session.Settings.V2rayNVersion, StringComparison.Ordinal))
        {
            return "stale_generation_or_profile";
        }

        if (!CoreFileHash.IsSha256(request.RequestNonce)
            || !CoreFileHash.IsSha256(request.SourceConfigSha256))
        {
            return "invalid_request_fields";
        }

        var now = DateTimeOffset.UtcNow;
        if (request.RequestedAtUtc < now - TimeSpan.FromSeconds(30)
            || request.RequestedAtUtc > now + TimeSpan.FromSeconds(5))
        {
            return "stale_request";
        }

        if (!GetNamedPipeClientProcessId(server.SafePipeHandle, out var connectedProcessId)
            || connectedProcessId != request.ProcessIdentity.ProcessId)
        {
            return "client_process_mismatch";
        }

        string? connectedSid = null;
        try
        {
            server.RunAsClient(() =>
            {
                connectedSid = WindowsIdentity.GetCurrent(TokenAccessLevels.Query).User?.Value;
            });
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException or InvalidOperationException)
        {
            return "client_identity_unavailable";
        }

        if (!string.Equals(connectedSid, session.AllowedClientSid.Value, StringComparison.Ordinal)
            || !string.Equals(request.ProcessIdentity.UserSid, connectedSid, StringComparison.Ordinal))
        {
            return "client_sid_mismatch";
        }

        string? actualProcessPath;
        try
        {
            using var process = Process.GetProcessById(request.ProcessIdentity.ProcessId);
            actualProcessPath = process.MainModule?.FileName;
        }
        catch (Exception exception) when (exception is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return "client_process_unavailable";
        }

        if (actualProcessPath is null
            || !PathEquals(actualProcessPath, session.ExpectedShimPath)
            || !PathEquals(request.ProcessIdentity.ExecutablePath, session.ExpectedShimPath))
        {
            return "client_executable_mismatch";
        }

        string sourcePath;
        try
        {
            sourcePath = ValidateRegularFile(request.SourceConfigPath, ".json");
        }
        catch (CoreSupervisionException)
        {
            return "source_config_invalid";
        }

        var sourceHash = await CoreFileHash.Sha256Async(sourcePath, cancellationToken).ConfigureAwait(false);
        return CoreFileHash.Equals(sourceHash, request.SourceConfigSha256)
            ? null
            : "source_config_hash_mismatch";
    }

    private async Task<CoreLaunchApproval> CreateApprovedResponseAsync(
        CoreLaunchRequest request,
        CoreLaunchApproval decision,
        CancellationToken cancellationToken)
    {
        if (decision.ActualCorePath is null
            || decision.ActualCoreSha256 is null
            || decision.PatchedConfigPath is null
            || decision.PatchedConfigSha256 is null
            || !CoreFileHash.IsSha256(decision.ActualCoreSha256)
            || !CoreFileHash.IsSha256(decision.PatchedConfigSha256))
        {
            return CoreLaunchApproval.Denied(request, "approval_payload_invalid");
        }

        string actualCorePath;
        string patchedConfigPath;
        try
        {
            actualCorePath = ValidateRegularFile(decision.ActualCorePath, ".exe");
            patchedConfigPath = ValidateRegularFile(decision.PatchedConfigPath, ".json");
        }
        catch (CoreSupervisionException)
        {
            return CoreLaunchApproval.Denied(request, "approval_path_invalid");
        }

        if (PathEquals(actualCorePath, session.ExpectedShimPath)
            || PathEquals(patchedConfigPath, request.SourceConfigPath)
            || !PathEquals(Path.GetDirectoryName(actualCorePath)!, Path.GetDirectoryName(session.ExpectedShimPath)!))
        {
            return CoreLaunchApproval.Denied(request, "approval_path_conflict");
        }

        var actualHash = await CoreFileHash.Sha256Async(actualCorePath, cancellationToken).ConfigureAwait(false);
        var patchedHash = await CoreFileHash.Sha256Async(patchedConfigPath, cancellationToken).ConfigureAwait(false);
        if (!CoreFileHash.Equals(actualHash, decision.ActualCoreSha256)
            || !CoreFileHash.Equals(patchedHash, decision.PatchedConfigSha256))
        {
            return CoreLaunchApproval.Denied(request, "approval_hash_mismatch");
        }

        return new CoreLaunchApproval(
            CoreSupervisionProtocol.Version,
            Approved: true,
            ErrorCode: null,
            request.RequestNonce,
            Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)),
            request.Generation,
            request.V2rayNVersion,
            request.CoreKind,
            actualCorePath,
            actualHash,
            patchedConfigPath,
            patchedHash,
            DateTimeOffset.UtcNow + session.ApprovalLifetime);
    }

    private static string ValidateRegularFile(string path, string expectedExtension)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new CoreSupervisionException("invalid_path", "An approved path is empty.");
        }

        var fullPath = Path.GetFullPath(path);
        var root = Path.GetPathRoot(fullPath) ?? string.Empty;
        if (!Path.IsPathFullyQualified(fullPath)
            || fullPath.AsSpan(root.Length).Contains(':')
            || !string.Equals(Path.GetExtension(fullPath), expectedExtension, StringComparison.OrdinalIgnoreCase)
            || !File.Exists(fullPath)
            || File.GetAttributes(fullPath).HasFlag(FileAttributes.ReparsePoint))
        {
            throw new CoreSupervisionException("invalid_path", "An approved path is not a regular local file.");
        }

        return fullPath;
    }

    private static bool PathEquals(string first, string second)
    {
        return string.Equals(Path.GetFullPath(first), Path.GetFullPath(second), StringComparison.OrdinalIgnoreCase);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientProcessId);
}
