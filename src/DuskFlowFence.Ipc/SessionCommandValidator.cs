using System.Security.Cryptography;

namespace DuskFlowFence.Ipc;

public enum CommandEnvelopeValidationCode
{
    Accepted,
    InvalidRequestId,
    InvalidLease,
    InvalidSessionNonce,
    InvalidSequence,
}

public sealed class SessionCommandValidator : IDisposable
{
    private readonly object _gate = new();
    private readonly Guid _leaseId;
    private readonly byte[] _sessionNonce;
    private long _lastAcceptedSequence;
    private bool _disposed;

    public SessionCommandValidator(Guid leaseId, string sessionNonce)
    {
        if (leaseId == Guid.Empty)
        {
            throw new ArgumentException("The lease identifier is empty.", nameof(leaseId));
        }

        if (!IpcHandshake.IsBase64OfExactLength(
                sessionNonce,
                IpcHandshake.SessionNonceBytes))
        {
            throw new ArgumentException(
                "The session nonce is invalid.",
                nameof(sessionNonce));
        }

        _leaseId = leaseId;
        _sessionNonce = Convert.FromBase64String(sessionNonce);
    }

    public long LastAcceptedSequence
    {
        get
        {
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                return _lastAcceptedSequence;
            }
        }
    }

    public CommandEnvelopeValidationCode ValidateAndConsume(ClientCommand command)
    {
        ArgumentNullException.ThrowIfNull(command);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (command.RequestId == Guid.Empty)
            {
                return CommandEnvelopeValidationCode.InvalidRequestId;
            }

            if (command.LeaseId != _leaseId)
            {
                return CommandEnvelopeValidationCode.InvalidLease;
            }

            if (!TryDecodeNonce(command.SessionNonce, out var supplied)
                || !CryptographicOperations.FixedTimeEquals(
                    supplied,
                    _sessionNonce))
            {
                CryptographicOperations.ZeroMemory(supplied);
                return CommandEnvelopeValidationCode.InvalidSessionNonce;
            }

            CryptographicOperations.ZeroMemory(supplied);
            if (command.CommandSequence != _lastAcceptedSequence + 1)
            {
                return CommandEnvelopeValidationCode.InvalidSequence;
            }

            _lastAcceptedSequence = command.CommandSequence;
            return CommandEnvelopeValidationCode.Accepted;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            CryptographicOperations.ZeroMemory(_sessionNonce);
            _disposed = true;
        }
    }

    private static bool TryDecodeNonce(string? value, out byte[] bytes)
    {
        bytes = [];
        if (!IpcHandshake.IsBase64OfExactLength(
                value,
                IpcHandshake.SessionNonceBytes))
        {
            return false;
        }

        bytes = Convert.FromBase64String(value!);
        return true;
    }
}
