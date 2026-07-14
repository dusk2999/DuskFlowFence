using System.Collections.Immutable;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;
using DuskFlowFence.Recovery;
using DuskFlowFence.Recovery.Windows;

namespace DuskFlowFence.Service.Runtime;

public interface IFormalEvidenceRecorder
{
    string? LastFailureCode { get; }

    FormalEvidenceCaptureRequest? CurrentRequest { get; }

    string? CurrentRequestSha256 { get; }

    FormalEvidenceRequestEnvelope? CurrentRequestEnvelope { get; }

    FormalPolicyEvidence? LatestPolicyEvidence { get; }

    void RecordServiceStarted();

    void RecordCaptureBoundary(bool started);

    FormalEvidenceCommandAcceptance TryAcceptCommand(
        FormalEvidenceRequestEnvelope envelope,
        out FormalEvidenceCommandReceipt? receipt);

    void RecordPolicy(PolicySnapshot snapshot);

    void RecordLeakSelfTest(LeakSelfTestStatus status);

    void RecordRecovery(
        FormalRecoveryTriggerKind trigger,
        ServiceLeaseSnapshot lease,
        bool completed);

    void RecordAcceptedIpcCommand(
        ClientCommand command,
        ServiceLeaseSnapshot lease,
        IpcDispatchResult result);
}

public sealed class NullFormalEvidenceRecorder : IFormalEvidenceRecorder
{
    public static NullFormalEvidenceRecorder Instance { get; } = new();

    public string? LastFailureCode => null;

    public FormalEvidenceCaptureRequest? CurrentRequest => null;

    public string? CurrentRequestSha256 => null;

    public FormalEvidenceRequestEnvelope? CurrentRequestEnvelope => null;

    public FormalPolicyEvidence? LatestPolicyEvidence => null;

    public void RecordServiceStarted()
    {
    }

    public void RecordCaptureBoundary(bool started)
    {
    }

    public FormalEvidenceCommandAcceptance TryAcceptCommand(
        FormalEvidenceRequestEnvelope envelope,
        out FormalEvidenceCommandReceipt? receipt)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        receipt = null;
        return FormalEvidenceCommandAcceptance.EvidenceFailure;
    }

    public void RecordPolicy(PolicySnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
    }

    public void RecordLeakSelfTest(LeakSelfTestStatus status)
    {
        ArgumentNullException.ThrowIfNull(status);
    }

    public void RecordRecovery(
        FormalRecoveryTriggerKind trigger,
        ServiceLeaseSnapshot lease,
        bool completed)
    {
        ArgumentNullException.ThrowIfNull(lease);
    }

    public void RecordAcceptedIpcCommand(
        ClientCommand command,
        ServiceLeaseSnapshot lease,
        IpcDispatchResult result)
    {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(lease);
        ArgumentNullException.ThrowIfNull(result);
    }
}

/// <summary>
/// Writes a bounded, service-authored evidence ledger below the protected
/// ProgramData state directory. The release harness may request a capture
/// window, but it cannot manufacture policy transitions, process identities,
/// or probe outcomes: those values are recorded by the running service.
/// </summary>
public sealed class WindowsFormalEvidenceRecorder : IFormalEvidenceRecorder
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        NumberHandling = JsonNumberHandling.Strict,
        MaxDepth = 64,
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly object _gate = new();
    private readonly DuskFlowFenceProgramDataPaths _paths;
    private readonly IJournalFileProtector _protector;
    private readonly IProtectedFileAccessValidator _validator;
    private readonly IServiceSettings _settings;
    private readonly RuntimeStateStore _runtimeState;
    private readonly int _serviceProcessId;
    private readonly DateTimeOffset _serviceStartedAt;
    private readonly List<FormalEvidenceEvent> _events = [];
    private readonly Dictionary<Guid, FormalEvidenceCommandCursor> _commandCursors = [];
    private long _revision;
    private string? _lastFailureCode;
    private FormalPolicyEvidence? _latestPolicyEvidence;

    public WindowsFormalEvidenceRecorder(
        DuskFlowFenceProgramDataPaths paths,
        IJournalFileProtector protector,
        IProtectedFileAccessValidator validator,
        IServiceSettings settings,
        RuntimeStateStore runtimeState)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
        _protector = protector ?? throw new ArgumentNullException(nameof(protector));
        _validator = validator ?? throw new ArgumentNullException(nameof(validator));
        _settings = settings ?? throw new ArgumentNullException(nameof(settings));
        _runtimeState = runtimeState ?? throw new ArgumentNullException(nameof(runtimeState));
        _serviceProcessId = Environment.ProcessId;
        using var process = Process.GetCurrentProcess();
        _serviceStartedAt = process.StartTime.ToUniversalTime();
        TryLoadExisting();
    }

    public string? LastFailureCode
    {
        get
        {
            lock (_gate)
            {
                return _lastFailureCode;
            }
        }
    }

    public FormalEvidenceCaptureRequest? CurrentRequest =>
        CurrentRequestEnvelope?.Request;

    public string? CurrentRequestSha256 =>
        CurrentRequestEnvelope?.RequestSha256;

    public FormalEvidenceRequestEnvelope? CurrentRequestEnvelope =>
        ReadCurrentRequest();

    public FormalPolicyEvidence? LatestPolicyEvidence
    {
        get
        {
            lock (_gate)
            {
                return _latestPolicyEvidence;
            }
        }
    }

    public void RecordServiceStarted() => Append(
        FormalEvidenceEventKind.ServiceStarted,
        policy: null,
        leakSelfTest: null,
        recovery: null);

    public void RecordCaptureBoundary(bool started) => Append(
        started
            ? FormalEvidenceEventKind.CaptureStarted
            : FormalEvidenceEventKind.CaptureStopped,
        policy: LatestPolicyEvidence,
        leakSelfTest: null,
        recovery: null);

    public FormalEvidenceCommandAcceptance TryAcceptCommand(
        FormalEvidenceRequestEnvelope envelope,
        out FormalEvidenceCommandReceipt? receipt)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        receipt = null;
        var request = envelope.Request;
        lock (_gate)
        {
            var previousRevision = _revision;
            var previousEvents = _events.ToArray();
            var previousCursors = _commandCursors.ToArray();
            try
            {
                if (!IsSha256(envelope.RequestSha256))
                {
                    return FormalEvidenceCommandAcceptance.RejectedConflict;
                }

                _commandCursors.TryGetValue(request.CaptureRunId, out var cursor);
                if (cursor is null)
                {
                    if (request.CommandSequence != 1
                        || request.Command != FormalEvidenceCommandKind.Begin)
                    {
                        return FormalEvidenceCommandAcceptance.RejectedGap;
                    }
                }
                else
                {
                    if (!string.Equals(cursor.Scenario, request.Scenario, StringComparison.Ordinal)
                        || !string.Equals(
                            cursor.CandidatePayloadInventorySha256,
                            request.CandidatePayloadInventorySha256,
                            StringComparison.OrdinalIgnoreCase))
                    {
                        return FormalEvidenceCommandAcceptance.RejectedConflict;
                    }
                    if (request.CommandSequence == cursor.LastAcceptedSequence)
                    {
                        return string.Equals(
                                cursor.LastRequestSha256,
                                envelope.RequestSha256,
                                StringComparison.OrdinalIgnoreCase)
                            ? FormalEvidenceCommandAcceptance.Duplicate
                            : FormalEvidenceCommandAcceptance.RejectedConflict;
                    }
                    if (request.CommandSequence != cursor.LastAcceptedSequence + 1)
                    {
                        return request.CommandSequence > cursor.LastAcceptedSequence
                            ? FormalEvidenceCommandAcceptance.RejectedGap
                            : FormalEvidenceCommandAcceptance.RejectedConflict;
                    }
                    if (!cursor.CaptureStarted
                        || cursor.CaptureStopped
                        || request.Command == FormalEvidenceCommandKind.Begin)
                    {
                        return FormalEvidenceCommandAcceptance.RejectedState;
                    }
                }

                var acceptedAt = DateTimeOffset.UtcNow;
                receipt = new FormalEvidenceCommandReceipt
                {
                    CaptureRunId = request.CaptureRunId,
                    Scenario = request.Scenario,
                    CandidatePayloadInventorySha256 =
                        request.CandidatePayloadInventorySha256,
                    CommandSequence = request.CommandSequence,
                    Command = request.Command,
                    Phase = request.Phase,
                    RequestSha256 = envelope.RequestSha256,
                    AcceptedAt = acceptedAt,
                };
                var nextCursor = new FormalEvidenceCommandCursor
                {
                    CaptureRunId = request.CaptureRunId,
                    Scenario = request.Scenario,
                    CandidatePayloadInventorySha256 =
                        request.CandidatePayloadInventorySha256,
                    LastAcceptedSequence = request.CommandSequence,
                    LastRequestSha256 = envelope.RequestSha256,
                    LastCommand = request.Command,
                    LastPhase = request.Phase,
                    CaptureStarted = cursor?.CaptureStarted == true
                        || request.Command == FormalEvidenceCommandKind.Begin,
                    CaptureStopped = request.Command == FormalEvidenceCommandKind.End,
                    UpdatedAt = acceptedAt,
                };

                _revision = checked(_revision + 1);
                _commandCursors[request.CaptureRunId] = nextCursor;
                _events.Add(new FormalEvidenceEvent
                {
                    Sequence = _revision,
                    EventId = Guid.NewGuid(),
                    Kind = request.Command switch
                    {
                        FormalEvidenceCommandKind.Begin =>
                            FormalEvidenceEventKind.CaptureStarted,
                        FormalEvidenceCommandKind.End =>
                            FormalEvidenceEventKind.CaptureStopped,
                        _ => FormalEvidenceEventKind.CommandAccepted,
                    },
                    OccurredAt = acceptedAt,
                    CaptureRunId = request.CaptureRunId,
                    ServiceProcessId = _serviceProcessId,
                    ServiceStartedAt = _serviceStartedAt,
                    Policy = LatestPolicyEvidence,
                    LeakSelfTest = null,
                    Recovery = null,
                    Command = receipt,
                    AcceptedIpcCommand = null,
                });
                TrimEvents();
                TrimCommandCursors();
                WriteDocument();
                _lastFailureCode = null;
                return FormalEvidenceCommandAcceptance.Accepted;
            }
            catch (Exception exception) when (exception is
                IOException or
                UnauthorizedAccessException or
                JsonException or
                DnsCheckpointStoreException or
                CryptographicException or
                OverflowException)
            {
                _revision = previousRevision;
                _events.Clear();
                _events.AddRange(previousEvents);
                _commandCursors.Clear();
                foreach (var previous in previousCursors)
                {
                    _commandCursors.Add(previous.Key, previous.Value);
                }
                _lastFailureCode = "formal-evidence.command-write-failed";
                receipt = null;
                return FormalEvidenceCommandAcceptance.EvidenceFailure;
            }
        }
    }

    public void RecordPolicy(PolicySnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var policy = CreatePolicyEvidence(snapshot);
        lock (_gate)
        {
            _latestPolicyEvidence = policy;
        }
        Append(
            FormalEvidenceEventKind.PolicySnapshot,
            policy,
            leakSelfTest: null,
            recovery: null);
    }

    public void RecordLeakSelfTest(LeakSelfTestStatus status)
    {
        ArgumentNullException.ThrowIfNull(status);
        Append(
            FormalEvidenceEventKind.LeakSelfTest,
            status.FormalEvidence?.Policy,
            status.FormalEvidence,
            recovery: null);
    }

    public void RecordRecovery(
        FormalRecoveryTriggerKind trigger,
        ServiceLeaseSnapshot lease,
        bool completed)
    {
        ArgumentNullException.ThrowIfNull(lease);
        Append(
            completed
                ? FormalEvidenceEventKind.RecoveryCompleted
                : FormalEvidenceEventKind.RecoveryTrigger,
            policy: null,
            leakSelfTest: null,
            new FormalRecoveryEvidence
            {
                Trigger = trigger,
                ClientLeaseId = lease.LeaseId,
                ClientProcessId = lease.Identity.ProcessId,
                ClientWindowsSessionId = lease.Identity.WindowsSessionId,
                ClientLeaseAcquiredAt = lease.AcquiredAt,
                Completed = completed,
            });
    }

    public void RecordAcceptedIpcCommand(
        ClientCommand command,
        ServiceLeaseSnapshot lease,
        IpcDispatchResult result)
    {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(lease);
        ArgumentNullException.ThrowIfNull(result);
        if (result.Code != CommandResultCode.Accepted)
        {
            return;
        }

        AppendAcceptedIpcCommand(new FormalAcceptedIpcCommandEvidence
        {
            RequestId = command.RequestId,
            OccurredAt = DateTimeOffset.UtcNow,
            ClientLeaseId = lease.LeaseId,
            ClientProcessId = lease.Identity.ProcessId,
            ClientWindowsSessionId = lease.Identity.WindowsSessionId,
            Kind = command.Kind,
            OutageId = command.OutageId,
            RiskChallengeId = result.RiskChallengeId ?? command.RiskChallengeId,
            RiskConfirmed = command.RiskConfirmed,
            ResultCode = result.Code,
            ReasonCode = result.ReasonCode,
            StatusSequence = result.Status.Sequence,
            Generation = result.Status.Generation,
        });
    }

    private void AppendAcceptedIpcCommand(FormalAcceptedIpcCommandEvidence command)
    {
        var request = ReadCurrentRequest();
        lock (_gate)
        {
            try
            {
                _revision = checked(_revision + 1);
                _events.Add(new FormalEvidenceEvent
                {
                    Sequence = _revision,
                    EventId = Guid.NewGuid(),
                    Kind = FormalEvidenceEventKind.IpcCommandAccepted,
                    OccurredAt = command.OccurredAt,
                    CaptureRunId = request?.Request.CaptureRunId,
                    ServiceProcessId = _serviceProcessId,
                    ServiceStartedAt = _serviceStartedAt,
                    Policy = LatestPolicyEvidence,
                    LeakSelfTest = null,
                    Recovery = null,
                    Command = null,
                    AcceptedIpcCommand = command,
                });
                TrimEvents();
                WriteDocument();
                _lastFailureCode = null;
            }
            catch (Exception exception) when (exception is
                IOException or
                UnauthorizedAccessException or
                JsonException or
                DnsCheckpointStoreException or
                CryptographicException or
                OverflowException)
            {
                _lastFailureCode = "formal-evidence.ipc-command-write-failed";
            }
        }
    }

    private void Append(
        FormalEvidenceEventKind kind,
        FormalPolicyEvidence? policy,
        FormalLeakSelfTestEvidence? leakSelfTest,
        FormalRecoveryEvidence? recovery)
    {
        var request = ReadCurrentRequest();
        lock (_gate)
        {
            try
            {
                _revision = checked(_revision + 1);
                _events.Add(new FormalEvidenceEvent
                {
                    Sequence = _revision,
                    EventId = Guid.NewGuid(),
                    Kind = kind,
                    OccurredAt = DateTimeOffset.UtcNow,
                    CaptureRunId = leakSelfTest?.CaptureRunId
                        ?? request?.Request.CaptureRunId,
                    ServiceProcessId = _serviceProcessId,
                    ServiceStartedAt = _serviceStartedAt,
                    Policy = policy,
                    LeakSelfTest = leakSelfTest,
                    Recovery = recovery,
                    Command = null,
                    AcceptedIpcCommand = null,
                });
                TrimEvents();

                WriteDocument();
                _lastFailureCode = null;
            }
            catch (Exception exception) when (exception is
                IOException or
                UnauthorizedAccessException or
                JsonException or
                DnsCheckpointStoreException or
                CryptographicException)
            {
                _lastFailureCode = "formal-evidence.write-failed";
            }
        }
    }

    private FormalPolicyEvidence CreatePolicyEvidence(PolicySnapshot snapshot)
    {
        var settings = _settings.Current.Settings;
        var interfaces = snapshot.Network.Interfaces
            .OrderBy(static item => item.Id.InterfaceGuid)
            .Select(item =>
            {
                var source = item.Facts.Snapshot;
                return new FormalInterfaceEvidence
                {
                    InterfaceGuid = item.Id.InterfaceGuid,
                    InterfaceLuid = item.Id.InterfaceLuid,
                    Ipv4IfIndex = checked((int)item.Id.Ipv4IfIndex),
                    Ipv6IfIndex = checked((int)item.Id.Ipv6IfIndex),
                    FriendlyName = source.FriendlyName,
                    MediaType = source.MediaType.ToString(),
                    Ssid = source.Ssid,
                    Role = item.Role.ToString(),
                    SelectedCampus = item.Id == snapshot.Network.SelectedCampusInterface?.Id,
                    SelectedMobile = item.Id == snapshot.Network.SelectedMobileInterface?.Id,
                    CampusProbeHealth = item.Facts.Health.CampusProbeHealth.ToString(),
                    PublicHealth = item.Facts.Health.PublicHealth.ToString(),
                    SourceAddresses = source.Ipv4Addresses
                        .Concat(source.Ipv6Addresses)
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .Order(StringComparer.OrdinalIgnoreCase)
                        .ToImmutableArray(),
                };
            })
            .ToImmutableArray();
        return new FormalPolicyEvidence
        {
            Generation = snapshot.Generation,
            ObservedAt = snapshot.CreatedAt,
            FromState = snapshot.Transition.From,
            State = snapshot.State,
            ActiveOutageId = snapshot.ActiveOutageId,
            CampusOverrideOutageId = snapshot.CampusOverride?.OutageId,
            CampusOverrideGrantedAt = snapshot.CampusOverride?.GrantedAt,
            CampusOverrideRiskConfirmed = snapshot.CampusOverride is not null,
            PromptRequired = snapshot.PromptRequired,
            RoleSignature = snapshot.Network.RoleSignature,
            ExternalDnsAction = snapshot.Traffic.ExternalDns.Action.ToString(),
            Ipv6Action = snapshot.Traffic.Ipv6.Action.ToString(),
            CampusBeaconUri = settings.CampusProbeUri,
            Interfaces = interfaces,
        };
    }

    private FormalEvidenceRequestEnvelope? ReadCurrentRequest()
    {
        try
        {
            if (!File.Exists(_paths.FormalEvidenceRequestPath))
            {
                return null;
            }

            _validator.Validate(_paths.FormalEvidenceRequestPath);
            var info = new FileInfo(_paths.FormalEvidenceRequestPath);
            if (info.Length is <= 0 or > FormalEvidenceProtocol.MaximumRequestBytes)
            {
                return null;
            }

            var bytes = File.ReadAllBytes(_paths.FormalEvidenceRequestPath);
            var request = JsonSerializer.Deserialize<FormalEvidenceCaptureRequest>(
                bytes,
                JsonOptions);
            var now = DateTimeOffset.UtcNow;
            if (request is null
                || request.SchemaVersion != FormalEvidenceProtocol.CurrentSchemaVersion
                || request.CaptureRunId == Guid.Empty
                || string.IsNullOrWhiteSpace(request.Scenario)
                || request.CandidatePayloadInventorySha256.Length != 64
                || request.CandidatePayloadInventorySha256.Any(static character =>
                    !Uri.IsHexDigit(character))
                || request.CommandSequence <= 0
                || string.IsNullOrWhiteSpace(request.Phase)
                || request.CreatedAt > now
                || request.ExpiresAt < now
                || request.ExpiresAt - request.CreatedAt > TimeSpan.FromMinutes(10))
            {
                return null;
            }

            return new FormalEvidenceRequestEnvelope(
                request,
                Convert.ToHexString(SHA256.HashData(bytes)));
        }
        catch (Exception exception) when (exception is
            IOException or
            UnauthorizedAccessException or
            JsonException or
            DnsCheckpointStoreException or
            CryptographicException)
        {
            lock (_gate)
            {
                _lastFailureCode = "formal-evidence.request-invalid";
            }
            return null;
        }
    }

    private void TryLoadExisting()
    {
        try
        {
            if (!File.Exists(_paths.FormalEvidencePath))
            {
                return;
            }

            _validator.Validate(_paths.FormalEvidencePath);
            var info = new FileInfo(_paths.FormalEvidencePath);
            if (info.Length is <= 0 or > FormalEvidenceProtocol.MaximumDocumentBytes)
            {
                _lastFailureCode = "formal-evidence.existing-invalid";
                return;
            }

            var document = JsonSerializer.Deserialize<FormalEvidenceDocument>(
                File.ReadAllBytes(_paths.FormalEvidencePath),
                JsonOptions);
            if (document is null
                || document.SchemaVersion != FormalEvidenceProtocol.CurrentSchemaVersion
                || document.Revision < 0
                || document.Events.Any(static item => item.Sequence <= 0)
                || document.Events.Select(static item => item.Sequence).Distinct().Count()
                    != document.Events.Length)
            {
                _lastFailureCode = "formal-evidence.existing-invalid";
                return;
            }

            _revision = document.Revision;
            _events.AddRange(document.Events
                .OrderBy(static item => item.Sequence)
                .TakeLast(FormalEvidenceProtocol.MaximumRetainedEvents));
            foreach (var cursor in document.CommandCursors)
            {
                if (!IsValidCursor(cursor)
                    || !_commandCursors.TryAdd(cursor.CaptureRunId, cursor))
                {
                    _events.Clear();
                    _commandCursors.Clear();
                    _revision = 0;
                    _lastFailureCode = "formal-evidence.existing-invalid";
                    return;
                }
            }
        }
        catch (Exception exception) when (exception is
            IOException or
            UnauthorizedAccessException or
            JsonException or
            DnsCheckpointStoreException)
        {
            _lastFailureCode = "formal-evidence.existing-invalid";
        }
    }

    private void WriteDocument()
    {
        Directory.CreateDirectory(_paths.StateDirectory);
        var temporary = Path.Combine(
            _paths.StateDirectory,
            $"formal-evidence.{Guid.NewGuid():N}.tmp");
        try
        {
            var document = new FormalEvidenceDocument
            {
                Revision = _revision,
                UpdatedAt = DateTimeOffset.UtcNow,
                Events = _events.ToImmutableArray(),
                CommandCursors = _commandCursors.Values
                    .OrderBy(static item => item.UpdatedAt)
                    .ToImmutableArray(),
            };
            var bytes = JsonSerializer.SerializeToUtf8Bytes(document, JsonOptions);
            if (bytes.Length > FormalEvidenceProtocol.MaximumDocumentBytes)
            {
                throw new IOException("The formal evidence ledger exceeded its size limit.");
            }

            using (var stream = new FileStream(
                       temporary,
                       FileMode.CreateNew,
                       FileAccess.Write,
                       FileShare.None,
                       64 * 1024,
                       FileOptions.WriteThrough))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            _protector.Protect(temporary);
            File.Move(temporary, _paths.FormalEvidencePath, overwrite: true);
            _protector.Protect(_paths.FormalEvidencePath);
            _validator.Validate(_paths.FormalEvidencePath);
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }
    }

    private void TrimEvents()
    {
        if (_events.Count > FormalEvidenceProtocol.MaximumRetainedEvents)
        {
            _events.RemoveRange(
                0,
                _events.Count - FormalEvidenceProtocol.MaximumRetainedEvents);
        }
    }

    private void TrimCommandCursors()
    {
        if (_commandCursors.Count <= FormalEvidenceProtocol.MaximumRetainedCommandCursors)
        {
            return;
        }

        var removable = _commandCursors.Values
            .Where(static item => item.CaptureStopped)
            .OrderBy(static item => item.UpdatedAt)
            .Take(_commandCursors.Count - FormalEvidenceProtocol.MaximumRetainedCommandCursors)
            .Select(static item => item.CaptureRunId)
            .ToArray();
        foreach (var runId in removable)
        {
            _commandCursors.Remove(runId);
        }

        if (_commandCursors.Count > FormalEvidenceProtocol.MaximumRetainedCommandCursors)
        {
            throw new IOException("Too many active formal evidence command cursors.");
        }
    }

    private static bool IsValidCursor(FormalEvidenceCommandCursor cursor) =>
        cursor.CaptureRunId != Guid.Empty
        && !string.IsNullOrWhiteSpace(cursor.Scenario)
        && IsSha256(cursor.CandidatePayloadInventorySha256)
        && cursor.LastAcceptedSequence > 0
        && IsSha256(cursor.LastRequestSha256)
        && !string.IsNullOrWhiteSpace(cursor.LastPhase)
        && cursor.CaptureStarted
        && (!cursor.CaptureStopped
            || cursor.LastCommand == FormalEvidenceCommandKind.End);

    private static bool IsSha256(string? value) =>
        value is { Length: 64 }
        && value.All(static character => Uri.IsHexDigit(character));
}
