using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace DuskFlowFence.Ipc;

public sealed record IpcDispatchResult(
    CommandResultCode Code,
    string ReasonCode,
    StatusSnapshot Status)
{
    public Guid? RiskChallengeId { get; init; }

    public DateTimeOffset? RiskChallengeExpiresAt { get; init; }
}

public interface IServiceIpcDispatcher
{
    ValueTask<IpcDispatchResult> DispatchAsync(
        ClientCommand command,
        CancellationToken cancellationToken);
}

[SupportedOSPlatform("windows")]
public sealed class ServiceIpcConnection
{
    private static readonly TimeSpan MaximumCommandClockSkew = TimeSpan.FromMinutes(2);
    private readonly ServiceLeaseManager _leaseManager;
    private readonly IServiceIpcDispatcher _dispatcher;
    private readonly TimeProvider _timeProvider;
    private readonly string _serviceVersion;
    private readonly TimeSpan _heartbeatInterval;

    public ServiceIpcConnection(
        ServiceLeaseManager leaseManager,
        IServiceIpcDispatcher dispatcher,
        TimeProvider timeProvider,
        string serviceVersion,
        TimeSpan heartbeatInterval)
    {
        _leaseManager = leaseManager ?? throw new ArgumentNullException(nameof(leaseManager));
        _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceVersion);
        if (serviceVersion.Length > 128 || serviceVersion.Any(char.IsControl))
        {
            throw new ArgumentException("The service version is invalid.", nameof(serviceVersion));
        }

        if (heartbeatInterval < TimeSpan.FromSeconds(1)
            || heartbeatInterval >= leaseManager.LeaseTimeout)
        {
            throw new ArgumentOutOfRangeException(nameof(heartbeatInterval));
        }

        _serviceVersion = serviceVersion;
        _heartbeatInterval = heartbeatInterval;
    }

    public async ValueTask RunAsync(
        Stream stream,
        WindowsPipeClientIdentity actualIdentity,
        bool appIdentityVerified,
        string appIdentityReasonCode,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(actualIdentity);
        if (!stream.CanRead || !stream.CanWrite)
        {
            throw new ArgumentException("The IPC stream must be duplex.", nameof(stream));
        }

        if (!appIdentityVerified
            || string.IsNullOrWhiteSpace(appIdentityReasonCode)
            || appIdentityReasonCode.Length > 128
            || appIdentityReasonCode.Any(char.IsControl))
        {
            throw new IpcProtocolException(
                "The UI application identity was not verified.");
        }

        var hello = await IpcFraming.ReadAsync<ClientHello>(stream, cancellationToken)
            .ConfigureAwait(false);
        var handshake = IpcHandshake.Validate(hello);
        if (!handshake.IsAccepted
            || !WindowsNamedPipeSecurity.MatchesHello(actualIdentity, hello))
        {
            throw new IpcProtocolException("The IPC client handshake was rejected.");
        }

        var leaseIdentity = new ServiceLeaseIdentity(
            actualIdentity.ProcessId,
            actualIdentity.WindowsSessionId,
            actualIdentity.AccountName);
        if (_leaseManager.TryAcquire(leaseIdentity, out var grant)
            != LeaseAcquireResult.Granted
            || grant is null)
        {
            throw new IpcProtocolException("The UI protection lease is already owned.");
        }

        var sessionNonce = IpcHandshake.CreateSessionNonce();
        using var commandValidator = new SessionCommandValidator(
            grant.Lease.LeaseId,
            sessionNonce);
        using var signer = new StatusSnapshotSigner(grant.StatusSigningKey);
        var leaseCompleted = false;
        try
        {
            var serviceHello = new ServiceHello
            {
                ProtocolVersion = handshake.NegotiatedProtocolVersion!.Value,
                ServiceVersion = _serviceVersion,
                LeaseId = grant.Lease.LeaseId,
                StatusSigningKey = Convert.ToBase64String(grant.StatusSigningKey),
                SessionNonce = sessionNonce,
                ClientChallenge = hello.ClientChallenge,
                AppIdentityVerified = true,
                AppIdentityReasonCode = appIdentityReasonCode,
                HeartbeatInterval = _heartbeatInterval,
                LeaseTimeout = _leaseManager.LeaseTimeout,
            };
            await IpcFraming.WriteAsync(stream, serviceHello, cancellationToken)
                .ConfigureAwait(false);

            while (!cancellationToken.IsCancellationRequested)
            {
                ClientCommand command;
                try
                {
                    command = await IpcFraming.ReadAsync<ClientCommand>(
                        stream,
                        cancellationToken).ConfigureAwait(false);
                }
                catch (IpcProtocolException exception)
                    when (exception.InnerException is EndOfStreamException)
                {
                    break;
                }

                var envelope = commandValidator.ValidateAndConsume(command);
                if (envelope != CommandEnvelopeValidationCode.Accepted
                    || !IsFresh(command.SentAt))
                {
                    await WriteProtocolErrorAsync(
                        stream,
                        command.RequestId,
                        envelope == CommandEnvelopeValidationCode.Accepted
                            ? "ipc.command-stale"
                            : $"ipc.envelope.{envelope}",
                        cancellationToken).ConfigureAwait(false);
                    break;
                }

                if (!_leaseManager.TryHeartbeat(grant.Lease.LeaseId, leaseIdentity))
                {
                    await WriteProtocolErrorAsync(
                        stream,
                        command.RequestId,
                        "ipc.lease-invalid",
                        cancellationToken).ConfigureAwait(false);
                    break;
                }

                var dispatched = await _dispatcher.DispatchAsync(
                    command,
                    cancellationToken).ConfigureAwait(false);
                ValidateDispatchResult(command, grant.Lease.LeaseId, dispatched);
                var status = dispatched.Status with
                {
                    LeaseId = grant.Lease.LeaseId,
                };
                var result = new CommandResult(
                    command.RequestId,
                    dispatched.Code,
                    dispatched.ReasonCode,
                    status.Sequence)
                {
                    RiskChallengeId = dispatched.RiskChallengeId,
                    RiskChallengeExpiresAt = dispatched.RiskChallengeExpiresAt,
                };
                var kind = status.PromptRequired
                    ? ServiceMessageKind.PromptRequired
                    : ServiceMessageKind.CommandResult;
                await IpcFraming.WriteAsync(
                    stream,
                    new ServiceMessage(
                        Guid.NewGuid(),
                        kind,
                        command.RequestId,
                        result,
                        signer.Sign(status),
                        _timeProvider.GetUtcNow()),
                    cancellationToken).ConfigureAwait(false);

                if (command.Kind == ClientCommandKind.ExitAndRestore
                    && dispatched.Code == CommandResultCode.Accepted)
                {
                    leaseCompleted = _leaseManager.Complete(
                        grant.Lease.LeaseId,
                        leaseIdentity);
                    break;
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(grant.StatusSigningKey);
            if (!leaseCompleted)
            {
                _leaseManager.MarkDisconnected(grant.Lease.LeaseId, leaseIdentity);
            }
        }
    }

    private bool IsFresh(DateTimeOffset sentAt)
    {
        if (sentAt == default)
        {
            return false;
        }

        var delta = _timeProvider.GetUtcNow() - sentAt;
        return delta.Duration() <= MaximumCommandClockSkew;
    }

    private static void ValidateDispatchResult(
        ClientCommand command,
        Guid leaseId,
        IpcDispatchResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentNullException.ThrowIfNull(result.Status);
        if (!Enum.IsDefined(result.Code)
            || string.IsNullOrWhiteSpace(result.ReasonCode)
            || result.ReasonCode.Length > 128
            || result.ReasonCode.Any(char.IsControl)
            || result.Status.Sequence < 0
            || (result.Status.LeaseId != Guid.Empty
                && result.Status.LeaseId != leaseId)
            || result.Status.CreatedAt == default
            || result.Status.ServiceInstanceId == Guid.Empty)
        {
            throw new IpcProtocolException(
                $"The service dispatcher returned an invalid result for {command.Kind}.");
        }
    }

    private async ValueTask WriteProtocolErrorAsync(
        Stream stream,
        Guid requestId,
        string reasonCode,
        CancellationToken cancellationToken)
    {
        await IpcFraming.WriteAsync(
            stream,
            new ServiceMessage(
                Guid.NewGuid(),
                ServiceMessageKind.ProtocolError,
                requestId == Guid.Empty ? null : requestId,
                new CommandResult(
                    requestId,
                    CommandResultCode.InvalidLease,
                    reasonCode,
                    StatusSequence: 0),
                Status: null,
                _timeProvider.GetUtcNow()),
            cancellationToken).ConfigureAwait(false);
    }
}
