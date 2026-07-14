using DuskFlowFence.Domain;
using DuskFlowFence.Network.Abstractions.Wfp;

namespace DuskFlowFence.Service.Coordination;

public interface IProtectionFactsSource
{
    ValueTask<ProtectionFacts> CaptureAsync(
        long generation,
        bool protectionSessionRequested,
        CancellationToken cancellationToken);
}

public interface IProtectionActionExecutor
{
    ValueTask RecoverUnfinishedSessionAsync(CancellationToken cancellationToken);

    ValueTask ExecuteAsync(
        PolicySnapshot snapshot,
        PolicyAction action,
        WfpTransactionCommitGuard commitGuard,
        CancellationToken cancellationToken);

    ValueTask EmergencyTightenAsync(
        long generation,
        string reasonCode,
        CancellationToken cancellationToken);

    ValueTask EmergencyStopManagedTrafficAsync(
        string reasonCode,
        CancellationToken cancellationToken);
}

public interface IPolicyNotificationSink
{
    ValueTask PublishStatusAsync(
        PolicySnapshot snapshot,
        CancellationToken cancellationToken);

    ValueTask PublishPromptRequiredAsync(
        PolicySnapshot snapshot,
        CancellationToken cancellationToken);

    ValueTask PublishUnknownInterfacePromptAsync(
        PolicySnapshot snapshot,
        CancellationToken cancellationToken);

    ValueTask PublishFailureAsync(
        long generation,
        string reasonCode,
        CancellationToken cancellationToken);
}

public interface IProtectionSessionController
{
    ValueTask<CoordinatorCommandResult> ExitAndRestoreAsync(
        CancellationToken cancellationToken = default);
}

public sealed record CoordinatorCommandResult(
    bool Accepted,
    long Generation,
    ProtectionState State,
    PolicyReasonCode Reason,
    OutageId? ActiveOutageId);

public sealed class ProtectionCoordinatorException : Exception
{
    public ProtectionCoordinatorException(string reasonCode, string message)
        : base(message)
    {
        ReasonCode = reasonCode;
    }

    public ProtectionCoordinatorException(
        string reasonCode,
        string message,
        Exception innerException)
        : base(message, innerException)
    {
        ReasonCode = reasonCode;
    }

    public string ReasonCode { get; }
}
