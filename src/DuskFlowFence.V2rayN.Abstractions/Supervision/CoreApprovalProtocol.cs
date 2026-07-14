namespace DuskFlowFence.V2rayN.Abstractions.Supervision;

public sealed record CoreProcessIdentity(
    int ProcessId,
    int ParentProcessId,
    string ExecutablePath,
    string UserSid);

public sealed record CoreLaunchRequest(
    int ProtocolVersion,
    string RequestNonce,
    long Generation,
    string V2rayNVersion,
    SupervisedCoreKind CoreKind,
    string SourceConfigPath,
    string SourceConfigSha256,
    CoreProcessIdentity ProcessIdentity,
    DateTimeOffset RequestedAtUtc);

public sealed record CoreLaunchApproval(
    int ProtocolVersion,
    bool Approved,
    string? ErrorCode,
    string RequestNonce,
    string? ApprovalNonce,
    long Generation,
    string V2rayNVersion,
    SupervisedCoreKind CoreKind,
    string? ActualCorePath,
    string? ActualCoreSha256,
    string? PatchedConfigPath,
    string? PatchedConfigSha256,
    DateTimeOffset ExpiresAtUtc)
{
    public static CoreLaunchApproval Denied(CoreLaunchRequest request, string errorCode)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(errorCode);

        return new CoreLaunchApproval(
            CoreSupervisionProtocol.Version,
            Approved: false,
            errorCode,
            request.RequestNonce,
            ApprovalNonce: null,
            request.Generation,
            request.V2rayNVersion,
            request.CoreKind,
            ActualCorePath: null,
            ActualCoreSha256: null,
            PatchedConfigPath: null,
            PatchedConfigSha256: null,
            DateTimeOffset.UtcNow);
    }
}

public interface ICoreLaunchApprovalClient
{
    Task<ICoreLaunchApprovalLease> RequestApprovalAsync(
        CoreLaunchRequest request,
        CoreShimSessionSettings session,
        CancellationToken cancellationToken);
}

/// <summary>
/// Keeps the authenticated Service connection alive for the complete lifetime
/// of the approved core. Losing that connection is a fail-closed signal: the
/// CoreShim must terminate the real core before dynamic Service-owned WFP
/// filters can disappear after a Service crash.
/// </summary>
public interface ICoreLaunchApprovalLease : IAsyncDisposable
{
    CoreLaunchApproval Approval { get; }

    CancellationToken ServiceDisconnected { get; }
}

public interface ICoreLaunchApprovalProvider
{
    ValueTask<CoreLaunchApproval> ApproveAsync(CoreLaunchRequest request, CancellationToken cancellationToken);
}

public sealed class DelegateCoreLaunchApprovalProvider(
    Func<CoreLaunchRequest, CancellationToken, ValueTask<CoreLaunchApproval>> callback)
    : ICoreLaunchApprovalProvider
{
    public ValueTask<CoreLaunchApproval> ApproveAsync(
        CoreLaunchRequest request,
        CancellationToken cancellationToken)
    {
        return callback(request, cancellationToken);
    }
}
