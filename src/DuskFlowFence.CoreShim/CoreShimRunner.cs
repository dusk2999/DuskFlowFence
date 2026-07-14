using System.Security.Cryptography;
using DuskFlowFence.V2rayN.Abstractions.Supervision;

namespace DuskFlowFence.CoreShim;

public interface ICoreProcessIdentitySource
{
    CoreProcessIdentity Capture();
}

public interface ISupervisedCoreProcessHost
{
    Task<int> RunAsync(
        string executablePath,
        IReadOnlyList<string> arguments,
        CancellationToken cancellationToken);
}

public sealed class CoreShimRunner(
    ICoreLaunchApprovalClient approvalClient,
    ISupervisedCoreProcessHost processHost,
    ICoreProcessIdentitySource identitySource)
{
    public async Task<int> RunAsync(
        CoreShimSessionSettings session,
        V2rayN7234CoreCommand command,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(command);

        if (session.CoreKind != command.CoreKind)
        {
            throw new CoreSupervisionException("core_kind_mismatch", "The command does not match the supervised core kind.");
        }

        var sourceConfigPath = ValidateRegularFile(command.SourceConfigPath, ".json");
        var sourceHash = await CoreFileHash.Sha256Async(sourceConfigPath, cancellationToken).ConfigureAwait(false);
        var processIdentity = identitySource.Capture();
        ValidateShimExecutableName(processIdentity.ExecutablePath, session.CoreKind);
        var request = new CoreLaunchRequest(
            CoreSupervisionProtocol.Version,
            Convert.ToHexString(RandomNumberGenerator.GetBytes(32)),
            session.Generation,
            session.V2rayNVersion,
            session.CoreKind,
            sourceConfigPath,
            sourceHash,
            processIdentity,
            DateTimeOffset.UtcNow);

        await using var approvalLease = await approvalClient.RequestApprovalAsync(
            request,
            session,
            cancellationToken).ConfigureAwait(false);
        var approval = approvalLease.Approval;
        ValidateApprovalEnvelope(request, approval);

        using var supervisedLifetime = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken,
            approvalLease.ServiceDisconnected);
        var supervisedToken = supervisedLifetime.Token;

        var actualCorePath = ValidateRegularFile(approval.ActualCorePath!, ".exe");
        var patchedConfigPath = ValidateRegularFile(approval.PatchedConfigPath!, ".json");
        var currentExecutablePath = Path.GetFullPath(request.ProcessIdentity.ExecutablePath);
        if (PathEquals(actualCorePath, currentExecutablePath)
            || PathEquals(patchedConfigPath, sourceConfigPath))
        {
            throw new CoreSupervisionException("approval_path_conflict", "The approval would recursively launch the Shim or reuse the unpatched configuration.");
        }

        try
        {
            await VerifyApprovedFilesAsync(
                approval,
                actualCorePath,
                patchedConfigPath,
                supervisedToken).ConfigureAwait(false);
            var validationExitCode = await processHost.RunAsync(
                actualCorePath,
                command.BuildValidationArguments(patchedConfigPath),
                supervisedToken).ConfigureAwait(false);
            if (validationExitCode != 0)
            {
                throw new CoreSupervisionException("core_config_check_failed", "The real core rejected the patched configuration.");
            }

            if (DateTimeOffset.UtcNow >= approval.ExpiresAtUtc)
            {
                throw new CoreSupervisionException("approval_expired", "The one-time core approval expired during validation.");
            }

            await VerifyApprovedFilesAsync(
                approval,
                actualCorePath,
                patchedConfigPath,
                supervisedToken).ConfigureAwait(false);
            return await processHost.RunAsync(
                actualCorePath,
                command.BuildRunArguments(patchedConfigPath),
                supervisedToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException exception)
            when (approvalLease.ServiceDisconnected.IsCancellationRequested
                && !cancellationToken.IsCancellationRequested)
        {
            throw new CoreSupervisionException(
                "service_liveness_lost",
                "The authenticated Service lifetime ended; the real core was terminated fail-closed.",
                exception);
        }
    }

    private static void ValidateApprovalEnvelope(CoreLaunchRequest request, CoreLaunchApproval approval)
    {
        if (!approval.Approved)
        {
            throw new CoreSupervisionException(approval.ErrorCode ?? "approval_denied", "The Service denied the supervised core launch.");
        }

        if (approval.ProtocolVersion != CoreSupervisionProtocol.Version
            || approval.Generation != request.Generation
            || approval.CoreKind != request.CoreKind
            || !string.Equals(approval.V2rayNVersion, request.V2rayNVersion, StringComparison.Ordinal)
            || !string.Equals(approval.RequestNonce, request.RequestNonce, StringComparison.Ordinal)
            || !CoreFileHash.IsSha256(approval.ApprovalNonce)
            || !CoreFileHash.IsSha256(approval.ActualCoreSha256)
            || !CoreFileHash.IsSha256(approval.PatchedConfigSha256)
            || approval.ActualCorePath is null
            || approval.PatchedConfigPath is null
            || approval.ExpiresAtUtc <= DateTimeOffset.UtcNow
            || approval.ExpiresAtUtc > DateTimeOffset.UtcNow + TimeSpan.FromSeconds(30))
        {
            throw new CoreSupervisionException("invalid_approval", "The Service approval does not match the current one-time launch request.");
        }
    }

    private static async Task VerifyApprovedFilesAsync(
        CoreLaunchApproval approval,
        string actualCorePath,
        string patchedConfigPath,
        CancellationToken cancellationToken)
    {
        var actualHash = await CoreFileHash.Sha256Async(actualCorePath, cancellationToken).ConfigureAwait(false);
        var patchedHash = await CoreFileHash.Sha256Async(patchedConfigPath, cancellationToken).ConfigureAwait(false);
        if (!CoreFileHash.Equals(actualHash, approval.ActualCoreSha256!)
            || !CoreFileHash.Equals(patchedHash, approval.PatchedConfigSha256!))
        {
            throw new CoreSupervisionException("approved_file_hash_mismatch", "An approved core launch file changed before execution.");
        }
    }

    private static void ValidateShimExecutableName(string executablePath, SupervisedCoreKind coreKind)
    {
        var name = Path.GetFileName(executablePath);
        var valid = coreKind switch
        {
            SupervisedCoreKind.Xray => string.Equals(name, "xray.exe", StringComparison.OrdinalIgnoreCase),
            SupervisedCoreKind.SingBox => string.Equals(name, "sing-box.exe", StringComparison.OrdinalIgnoreCase)
                || string.Equals(name, "sing-box-client.exe", StringComparison.OrdinalIgnoreCase),
            _ => false,
        };
        if (!valid)
        {
            throw new CoreSupervisionException(
                "shim_executable_name_mismatch",
                "The CoreShim executable name does not match the approved v2rayN core slot.");
        }
    }

    private static string ValidateRegularFile(string path, string expectedExtension)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new CoreSupervisionException("invalid_approved_path", "An approved launch path is empty.");
        }

        var fullPath = Path.GetFullPath(path);
        var root = Path.GetPathRoot(fullPath) ?? string.Empty;
        if (!Path.IsPathFullyQualified(fullPath)
            || fullPath.AsSpan(root.Length).Contains(':')
            || !string.Equals(Path.GetExtension(fullPath), expectedExtension, StringComparison.OrdinalIgnoreCase)
            || !File.Exists(fullPath)
            || File.GetAttributes(fullPath).HasFlag(FileAttributes.ReparsePoint))
        {
            throw new CoreSupervisionException("invalid_approved_path", "An approved launch path is not a regular local file.");
        }

        return fullPath;
    }

    private static bool PathEquals(string first, string second)
    {
        return string.Equals(Path.GetFullPath(first), Path.GetFullPath(second), StringComparison.OrdinalIgnoreCase);
    }
}
