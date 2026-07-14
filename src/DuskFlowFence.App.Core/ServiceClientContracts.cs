using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;

namespace DuskFlowFence.App.Core;

public enum ServiceConnectionState
{
    Disconnected,
    Connecting,
    Connected,
    Untrusted,
}

public sealed record ClientProcessIdentity(
    string AppVersion,
    int ProcessId,
    int WindowsSessionId,
    string UserSid);

public sealed record ServiceConnectionChanged(
    ServiceConnectionState State,
    string ReasonCode,
    string UserMessage);

public sealed record VerifiedStatusReceived(
    StatusSnapshot Snapshot,
    ServiceMessageKind SourceKind);

public interface IClientProcessIdentitySource
{
    ClientProcessIdentity GetCurrent();
}

public interface IProtectionServiceClient : IAsyncDisposable
{
    event EventHandler<ServiceConnectionChanged>? ConnectionChanged;

    event EventHandler<VerifiedStatusReceived>? StatusReceived;

    event EventHandler<VerifiedStatusReceived>? PromptRequested;

    ServiceConnectionState ConnectionState { get; }

    StatusSnapshot? LastVerifiedStatus { get; }

    ValueTask ConnectAsync(CancellationToken cancellationToken = default);

    ValueTask<CommandResult> SendCommandAsync(
        ClientCommandKind kind,
        OutageId? outageId = null,
        bool riskConfirmed = false,
        Guid? riskChallengeId = null,
        DuskFlowFenceSettings? settings = null,
        long? expectedSettingsRevision = null,
        CancellationToken cancellationToken = default);

    ValueTask<StatusSnapshot> WaitForStatusAsync(
        Func<StatusSnapshot, bool> predicate,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);
}

public sealed class ServiceTrustException : Exception
{
    public ServiceTrustException(string reasonCode, string message)
        : base(message)
    {
        ReasonCode = reasonCode;
    }

    public string ReasonCode { get; }
}

public sealed class ServiceUnavailableException : Exception
{
    public ServiceUnavailableException(string message)
        : base(message)
    {
    }

    public ServiceUnavailableException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
