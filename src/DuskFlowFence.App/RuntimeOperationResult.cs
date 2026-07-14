namespace DuskFlowFence.App;

internal sealed record RuntimeOperationResult(
    bool Succeeded,
    string Message,
    string? ReasonCode = null);
