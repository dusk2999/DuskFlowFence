using DuskFlowFence.Domain;
using DuskFlowFence.Network.Abstractions;

namespace DuskFlowFence.Service.Runtime;

public sealed record V2rayNRuntimeObservation
{
    public required V2rayNRuntimeStatus Status { get; init; }

    public string? ExecutablePath { get; init; }

    public string? FileVersion { get; init; }

    public string? CoreKind { get; init; }

    public string? CoreExecutablePath { get; init; }

    public int? CoreProcessId { get; init; }

    public bool? TunEnabled { get; init; }

    public ProxyNodeHealth NodeHealth { get; init; } = ProxyNodeHealth.Unknown;

    public string? ReasonCode { get; init; }
}

public sealed record RuntimeObservation(
    NetworkInventorySnapshot Inventory,
    NetworkFactsSnapshot NetworkFacts,
    V2rayNRuntimeObservation V2rayN,
    string RoleSignature,
    DateTimeOffset CapturedAt);

public sealed class RuntimeStateStore
{
    private readonly object _gate = new();
    private RuntimeObservation? _observation;
    private RecoveryStatus _recoveryStatus = RecoveryStatus.NotRequired;
    private string? _recoveryConflictCode;
    private string? _verifiedRoleSignature;
    private bool _safetyComponentsVerified;

    public RuntimeObservation? Observation
    {
        get
        {
            lock (_gate)
            {
                return _observation;
            }
        }
    }

    public RecoveryStatus RecoveryStatus
    {
        get
        {
            lock (_gate)
            {
                return _recoveryStatus;
            }
        }
    }

    public string? RecoveryConflictCode
    {
        get
        {
            lock (_gate)
            {
                return _recoveryConflictCode;
            }
        }
    }

    public void SetObservation(RuntimeObservation observation)
    {
        ArgumentNullException.ThrowIfNull(observation);
        lock (_gate)
        {
            _observation = observation;
            if (!string.Equals(
                    _verifiedRoleSignature,
                    observation.RoleSignature,
                    StringComparison.Ordinal))
            {
                _safetyComponentsVerified = false;
            }
        }
    }

    public (bool Verified, bool RequiresArming) GetSafetyState(
        string roleSignature)
    {
        lock (_gate)
        {
            var topologyMatches = string.Equals(
                _verifiedRoleSignature,
                roleSignature,
                StringComparison.Ordinal);
            return (
                _safetyComponentsVerified && topologyMatches,
                !_safetyComponentsVerified || !topologyMatches);
        }
    }

    public void MarkSafetyVerified(string roleSignature)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(roleSignature);
        lock (_gate)
        {
            _verifiedRoleSignature = roleSignature;
            _safetyComponentsVerified = true;
        }
    }

    public void InvalidateSafety()
    {
        lock (_gate)
        {
            _safetyComponentsVerified = false;
        }
    }

    public void SetRecovery(RecoveryStatus status, string? conflictCode = null)
    {
        lock (_gate)
        {
            _recoveryStatus = status;
            _recoveryConflictCode = conflictCode;
            if (status is RecoveryStatus.Required
                or RecoveryStatus.InProgress
                or RecoveryStatus.Failed)
            {
                _safetyComponentsVerified = false;
            }
        }
    }
}
