using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;
using DuskFlowFence.Service.Coordination;

namespace DuskFlowFence.Service.Runtime;

public interface IServiceStatusProvider
{
    long CurrentSequence { get; }

    StatusSnapshot GetCurrent();
}

public sealed class ServiceStatusStore :
    IServiceStatusProvider,
    IPolicyNotificationSink
{
    private readonly object _gate = new();
    private readonly Guid _serviceInstanceId = Guid.NewGuid();
    private readonly RuntimeStateStore _runtimeState;
    private readonly IServiceSettings _settings;
    private readonly IFormalEvidenceRecorder _formalEvidence;
    private PolicySnapshot? _policy;
    private long _sequence;
    private string? _failureCode;
    private LeakSelfTestStatus _leakSelfTest = LeakSelfTestStatus.NotRun;

    public ServiceStatusStore(
        RuntimeStateStore runtimeState,
        IServiceSettings settings)
        : this(runtimeState, settings, NullFormalEvidenceRecorder.Instance)
    {
    }

    public ServiceStatusStore(
        RuntimeStateStore runtimeState,
        IServiceSettings settings,
        IFormalEvidenceRecorder formalEvidence)
    {
        _runtimeState = runtimeState
            ?? throw new ArgumentNullException(nameof(runtimeState));
        _settings = settings ?? throw new ArgumentNullException(nameof(settings));
        _formalEvidence = formalEvidence
            ?? throw new ArgumentNullException(nameof(formalEvidence));
    }

    public long CurrentSequence
    {
        get
        {
            lock (_gate)
            {
                return _sequence;
            }
        }
    }

    public StatusSnapshot GetCurrent()
    {
        lock (_gate)
        {
            return CreateSnapshot();
        }
    }

    public ValueTask PublishStatusAsync(
        PolicySnapshot snapshot,
        CancellationToken cancellationToken)
    {
        return PublishAsync(snapshot, cancellationToken);
    }

    public ValueTask PublishPromptRequiredAsync(
        PolicySnapshot snapshot,
        CancellationToken cancellationToken)
    {
        return PublishAsync(snapshot, cancellationToken);
    }

    public ValueTask PublishUnknownInterfacePromptAsync(
        PolicySnapshot snapshot,
        CancellationToken cancellationToken)
    {
        return PublishAsync(snapshot, cancellationToken);
    }

    public ValueTask PublishFailureAsync(
        long generation,
        string reasonCode,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrWhiteSpace(reasonCode);
        lock (_gate)
        {
            _failureCode = reasonCode;
            _sequence = checked(_sequence + 1);
        }

        return ValueTask.CompletedTask;
    }

    public void SetLeakSelfTest(LeakSelfTestStatus status)
    {
        ArgumentNullException.ThrowIfNull(status);
        lock (_gate)
        {
            _leakSelfTest = status;
            _sequence = checked(_sequence + 1);
        }
        _formalEvidence.RecordLeakSelfTest(status);
    }

    private ValueTask PublishAsync(
        PolicySnapshot snapshot,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            if (_policy is not null && snapshot.Generation < _policy.Generation)
            {
                return ValueTask.CompletedTask;
            }

            _policy = snapshot;
            _failureCode = null;
            _sequence = checked(_sequence + 1);
        }

        _formalEvidence.RecordPolicy(snapshot);

        return ValueTask.CompletedTask;
    }

    private StatusSnapshot CreateSnapshot()
    {
        var policy = _policy;
        var observation = _runtimeState.Observation;
        var v2rayN = observation?.V2rayN;
        var settings = _settings.Current;
        var interfaces = policy is null
            ? ImmutableArray<InterfaceStatus>.Empty
            : policy.Network.Interfaces.Select(item =>
            {
                var source = observation?.Inventory.FindByGuid(item.Id.InterfaceGuid);
                return new InterfaceStatus(
                    item.Id,
                    item.Facts.Snapshot.FriendlyName,
                    item.Role,
                    item.Facts.Health.LinkHealth,
                    item.Facts.Health.CampusProbeHealth,
                    item.Facts.Health.PublicHealth,
                    item == policy.Network.SelectedCampusInterface
                        || item == policy.Network.SelectedMobileInterface,
                    item.Facts.Snapshot.RememberedRole
                        != RememberedInterfaceRole.None)
                {
                    FingerprintId = source is null
                        ? CreateFallbackFingerprint(item)
                        : NetworkFingerprintIdentifier.Create(source),
                    CanConfirmRole = item.IsLinkActive
                        && item.Role is InterfaceRole.Campus
                            or InterfaceRole.MobileCandidate
                            or InterfaceRole.Unknown,
                };
            }).ToImmutableArray();
        var campusHealth = policy?.Network.CampusInterfaces
            .Select(static item => item.Facts.Health.CampusProbeHealth)
            .DefaultIfEmpty(HealthStatus.Unknown)
            .Max() ?? HealthStatus.Unknown;
        var campusPublic = policy?.Network.CampusInterfaces
            .Select(static item => item.Facts.Health.PublicHealth)
            .DefaultIfEmpty(HealthStatus.Unknown)
            .Max() ?? HealthStatus.Unknown;
        var mobilePublic = policy?.Network.SelectedMobileInterface?
            .Facts.Health.PublicHealth ?? HealthStatus.Unknown;
        return new StatusSnapshot
        {
            ServiceInstanceId = _serviceInstanceId,
            LeaseId = Guid.Empty,
            Sequence = _sequence,
            Generation = policy?.Generation ?? 0,
            CreatedAt = DateTimeOffset.UtcNow,
            State = policy?.State ?? ProtectionState.Idle,
            PrimaryReason = policy?.PrimaryReason
                ?? PolicyReasonCode.NoActiveProtectionSession,
            Reasons = policy?.Reasons ?? [],
            Interfaces = interfaces,
            V2rayNStatus = v2rayN?.Status ?? V2rayNRuntimeStatus.NotRunning,
            V2rayNPath = v2rayN?.ExecutablePath,
            V2rayNVersion = v2rayN?.FileVersion,
            V2rayNCoreKind = v2rayN?.CoreKind,
            TunEnabled = v2rayN?.TunEnabled,
            ActiveNodeDisplayId = null,
            CampusInternalHealth = campusHealth,
            CampusPublicHealth = campusPublic,
            MobilePublicHealth = mobilePublic,
            NodeHealth = v2rayN?.NodeHealth ?? ProxyNodeHealth.Unknown,
            DnsMode = GetDnsMode(policy),
            Ipv6Egress = GetIpv6Mode(policy),
            ActiveOutageId = policy?.ActiveOutageId,
            PromptRequired = policy?.PromptRequired ?? false,
            CanOfferCampusOverride = policy?.CanOfferCampusOverride ?? false,
            IsHighRisk = policy?.IsHighRisk ?? false,
            RecoveryRequired = _runtimeState.RecoveryStatus is
                RecoveryStatus.Required or RecoveryStatus.InProgress or RecoveryStatus.Failed,
            ConflictCode = _failureCode ?? _runtimeState.RecoveryConflictCode,
            SettingsRevision = settings.Revision,
            FirstRunCompleted = settings.Settings.FirstRunCompleted,
            SettingsValidationCodes = settings.Validation.Issues
                .Select(static issue => issue.Code)
                .ToImmutableArray(),
            LeakSelfTest = _leakSelfTest,
        };
    }

    private static string GetDnsMode(PolicySnapshot? policy)
    {
        return policy?.Traffic.ExternalDns.Action switch
        {
            TrafficAction.UseMobileDoh => "mobile-doh",
            TrafficAction.UseCampusDoh => "campus-doh-temporary-override",
            TrafficAction.ReturnServFail => "blocked-servfail",
            TrafficAction.Baseline => "system-baseline",
            _ => "blocked",
        };
    }

    private static string GetIpv6Mode(PolicySnapshot? policy)
    {
        return policy?.Traffic.Ipv6.Action switch
        {
            TrafficAction.UseSelectedMobile => "mobile",
            TrafficAction.UseCampus => "campus-temporary-override",
            TrafficAction.Baseline => "system-baseline",
            _ => "blocked",
        };
    }

    private static string CreateFallbackFingerprint(InterfaceClassification item)
    {
        var material = string.Concat(
            item.Id.InterfaceGuid.ToString("N"),
            ":",
            item.Id.InterfaceLuid.ToString(
                System.Globalization.CultureInfo.InvariantCulture));
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(material)));
    }
}
