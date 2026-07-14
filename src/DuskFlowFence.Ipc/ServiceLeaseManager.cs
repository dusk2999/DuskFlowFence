using System.Security.Cryptography;

namespace DuskFlowFence.Ipc;

public sealed record ServiceLeaseIdentity(
    int ProcessId,
    int WindowsSessionId,
    string UserName);

public sealed record ServiceLeaseSnapshot(
    Guid LeaseId,
    ServiceLeaseIdentity Identity,
    DateTimeOffset AcquiredAt,
    DateTimeOffset LastHeartbeatAt,
    bool IsConnected);

public sealed record ServiceLeaseGrant(
    ServiceLeaseSnapshot Lease,
    byte[] StatusSigningKey)
{
    public override string ToString()
    {
        return $"ServiceLeaseGrant {{ Lease = {Lease}, StatusSigningKey = [REDACTED] }}";
    }
}

public enum LeaseAcquireResult
{
    Granted,
    AlreadyOwned,
}

public sealed class ServiceLeaseManager
{
    private const int SigningKeyBytes = 32;
    private readonly object _gate = new();
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _leaseTimeout;
    private ServiceLeaseSnapshot? _active;
    private bool _expirationPaused;
    private bool _recoveryPending;

    public ServiceLeaseManager(
        TimeProvider timeProvider,
        TimeSpan leaseTimeout)
    {
        _timeProvider = timeProvider
            ?? throw new ArgumentNullException(nameof(timeProvider));
        if (leaseTimeout < TimeSpan.FromSeconds(3)
            || leaseTimeout > TimeSpan.FromMinutes(1))
        {
            throw new ArgumentOutOfRangeException(nameof(leaseTimeout));
        }

        _leaseTimeout = leaseTimeout;
    }

    public TimeSpan LeaseTimeout => _leaseTimeout;

    public bool IsExpirationPaused
    {
        get
        {
            lock (_gate)
            {
                return _expirationPaused;
            }
        }
    }

    public LeaseAcquireResult TryAcquire(
        ServiceLeaseIdentity identity,
        out ServiceLeaseGrant? grant)
    {
        ValidateIdentity(identity);
        lock (_gate)
        {
            if (_active is not null || _recoveryPending)
            {
                grant = null;
                return LeaseAcquireResult.AlreadyOwned;
            }

            var now = _timeProvider.GetUtcNow();
            _active = new ServiceLeaseSnapshot(
                Guid.NewGuid(),
                identity,
                now,
                now,
                IsConnected: true);
            grant = new ServiceLeaseGrant(
                _active,
                RandomNumberGenerator.GetBytes(SigningKeyBytes));
            return LeaseAcquireResult.Granted;
        }
    }

    public bool TryHeartbeat(Guid leaseId, ServiceLeaseIdentity identity)
    {
        ValidateIdentity(identity);
        lock (_gate)
        {
            if (!Matches(_active, leaseId, identity))
            {
                return false;
            }

            _active = _active! with
            {
                LastHeartbeatAt = _timeProvider.GetUtcNow(),
                IsConnected = true,
            };
            return true;
        }
    }

    public bool MarkDisconnected(Guid leaseId, ServiceLeaseIdentity identity)
    {
        ValidateIdentity(identity);
        lock (_gate)
        {
            if (!Matches(_active, leaseId, identity))
            {
                return false;
            }

            _active = _active! with { IsConnected = false };
            return true;
        }
    }

    public bool TryGetActive(Guid leaseId, out ServiceLeaseSnapshot? lease)
    {
        lock (_gate)
        {
            if (_active is null || _active.LeaseId != leaseId)
            {
                lease = null;
                return false;
            }

            lease = _active;
            return true;
        }
    }

    public bool Complete(Guid leaseId, ServiceLeaseIdentity identity)
    {
        ValidateIdentity(identity);
        lock (_gate)
        {
            if (!Matches(_active, leaseId, identity))
            {
                return false;
            }

            _active = null;
            return true;
        }
    }

    public bool TryTakeExpired(out ServiceLeaseSnapshot? expiredLease)
    {
        lock (_gate)
        {
            if (_expirationPaused
                || _recoveryPending
                || _active is null
                || _timeProvider.GetUtcNow() - _active.LastHeartbeatAt < _leaseTimeout)
            {
                expiredLease = null;
                return false;
            }

            expiredLease = _active;
            _active = null;
            _recoveryPending = true;
            return true;
        }
    }

    /// <summary>
    /// Releases the ownership gate only after the expired lease's baseline
    /// recovery has been acknowledged by the protection coordinator.
    /// </summary>
    public void CompleteExpiredLeaseRecovery()
    {
        lock (_gate)
        {
            if (!_recoveryPending)
            {
                throw new InvalidOperationException(
                    "No expired UI lease recovery is pending.");
            }

            _recoveryPending = false;
        }
    }

    public void PauseExpirationForSystemSuspend()
    {
        lock (_gate)
        {
            _expirationPaused = true;
        }
    }

    public void ResumeExpirationAfterSystemSuspend()
    {
        lock (_gate)
        {
            if (!_expirationPaused)
            {
                return;
            }

            _expirationPaused = false;
            if (_active is not null)
            {
                _active = _active with
                {
                    LastHeartbeatAt = _timeProvider.GetUtcNow(),
                };
            }
        }
    }

    public ServiceLeaseSnapshot? GetCurrent()
    {
        lock (_gate)
        {
            return _active;
        }
    }

    private static bool Matches(
        ServiceLeaseSnapshot? lease,
        Guid leaseId,
        ServiceLeaseIdentity identity)
    {
        return lease is not null
            && lease.LeaseId == leaseId
            && lease.Identity == identity;
    }

    private static void ValidateIdentity(ServiceLeaseIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        if (identity.ProcessId <= 0
            || identity.WindowsSessionId < 0
            || string.IsNullOrWhiteSpace(identity.UserName)
            || identity.UserName.Length > 256
            || identity.UserName.Any(char.IsControl))
        {
            throw new ArgumentException("The service lease identity is invalid.", nameof(identity));
        }
    }
}
