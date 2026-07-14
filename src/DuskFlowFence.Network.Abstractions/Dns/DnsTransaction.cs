using System.Collections.Immutable;
using System.Text.Json.Serialization;
using DuskFlowFence.Recovery;

namespace DuskFlowFence.Network.Abstractions.Dns;

public enum DnsTransactionPhase
{
    BaselineCaptured,
    Applying,
    Applied,
    Compensating,
    Compensated,
    RestorePlanning,
    Restoring,
    Restored,
    Conflict,
    Failed,
}

public enum DnsFamilyMutationStatus
{
    BaselineCaptured,
    MutationStarted,
    Applied,
    CompensationStarted,
    Compensated,
    RestorePlanned,
    RestoreStarted,
    Restored,
    NoAction,
    Conflict,
}

public enum DnsRestoreAction
{
    NoAction,
    RestoreBaseline,
    PreserveCurrentAndReportConflict,
}

public sealed record DnsFamilyRestoreDecision(
    DnsRestoreAction Action,
    DnsInterfaceFamilySettingsSnapshot Baseline,
    DnsInterfaceFamilySettingsSnapshot Applied,
    DnsInterfaceFamilySettingsSnapshot Current);

public static class DnsThreeWayRestorePlanner
{
    public static DnsFamilyRestoreDecision Decide(
        DnsInterfaceFamilySettingsSnapshot baseline,
        DnsInterfaceFamilySettingsSnapshot applied,
        DnsInterfaceFamilySettingsSnapshot current)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(applied);
        ArgumentNullException.ThrowIfNull(current);
        var comparer = DnsManagedFamilySettingsComparer.Instance;
        var sharedDecision = ThreeWayRestore.Decide(
            baseline,
            applied,
            current,
            comparer);
        var action = sharedDecision.Action switch
        {
            ThreeWayRestoreAction.NoAction => DnsRestoreAction.NoAction,
            ThreeWayRestoreAction.RestoreBaseline => DnsRestoreAction.RestoreBaseline,
            ThreeWayRestoreAction.PreserveCurrentAndReportConflict =>
                DnsRestoreAction.PreserveCurrentAndReportConflict,
            _ => throw new InvalidOperationException(
                "The shared three-way restore action is invalid."),
        };
        return new DnsFamilyRestoreDecision(action, baseline, applied, current);
    }
}

public sealed record DnsManagedFamilyCheckpoint
{
    public required DnsInterfaceFamilySettingsSnapshot Baseline { get; init; }

    public required DnsInterfaceFamilySettingsSnapshot IntendedApplied { get; init; }

    public DnsInterfaceFamilySettingsSnapshot? Applied { get; init; }

    public DnsInterfaceFamilySettingsSnapshot? Current { get; init; }

    public required DnsFamilyMutationStatus Status { get; init; }

    public required string OutcomeCode { get; init; }

    [JsonIgnore]
    public DnsInterfaceFamilySettingsSnapshot EffectiveApplied =>
        Applied ?? IntendedApplied;
}

public sealed record DnsManagedInterfaceCheckpoint
{
    public required Guid InterfaceGuid { get; init; }

    public required DnsManagedFamilyCheckpoint Ipv4 { get; init; }

    public required DnsManagedFamilyCheckpoint Ipv6 { get; init; }

    public DnsManagedFamilyCheckpoint GetFamily(DnsAddressFamily family)
    {
        return family switch
        {
            DnsAddressFamily.Ipv4 => Ipv4,
            DnsAddressFamily.Ipv6 => Ipv6,
            _ => throw new ArgumentOutOfRangeException(nameof(family)),
        };
    }

    public DnsManagedInterfaceCheckpoint WithFamily(
        DnsAddressFamily family,
        DnsManagedFamilyCheckpoint checkpoint)
    {
        ArgumentNullException.ThrowIfNull(checkpoint);
        return family switch
        {
            DnsAddressFamily.Ipv4 => this with { Ipv4 = checkpoint },
            DnsAddressFamily.Ipv6 => this with { Ipv6 = checkpoint },
            _ => throw new ArgumentOutOfRangeException(nameof(family)),
        };
    }
}

public sealed record DnsTransactionCheckpoint
{
    public const int CurrentSchemaVersion = 1;

    public required int SchemaVersion { get; init; }

    public required Guid TransactionId { get; init; }

    public required ulong Revision { get; init; }

    public required DnsTransactionPhase Phase { get; init; }

    public required DateTimeOffset CreatedAt { get; init; }

    public required DateTimeOffset UpdatedAt { get; init; }

    public ImmutableArray<DnsManagedInterfaceCheckpoint> Interfaces { get; init; } = [];
}

public interface IDnsTransactionCheckpointSink
{
    ValueTask PersistAsync(
        DnsTransactionCheckpoint checkpoint,
        CancellationToken cancellationToken = default);
}

public interface IDnsSettingsPlatform
{
    ValueTask<DnsInterfaceSettingsSnapshot> CaptureAsync(
        Guid interfaceGuid,
        CancellationToken cancellationToken = default);

    ValueTask WriteManagedSettingsAsync(
        Guid interfaceGuid,
        DnsInterfaceFamilySettingsSnapshot settings,
        CancellationToken cancellationToken = default);
}

public sealed class DnsTransactionException : Exception
{
    public DnsTransactionException(
        string code,
        DnsTransactionCheckpoint checkpoint,
        Exception innerException)
        : base($"The DNS transaction failed ({code}).", innerException)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        ArgumentNullException.ThrowIfNull(checkpoint);
        Code = code;
        Checkpoint = checkpoint;
    }

    public string Code { get; }

    public DnsTransactionCheckpoint Checkpoint { get; }
}

/// <summary>
/// Coordinates journal-before-mutation DNS writes. A durable checkpoint sink
/// is mandatory, so callers cannot accidentally mutate DNS without first
/// exporting the complete baseline.
/// </summary>
public sealed class DnsSettingsTransactionCoordinator
{
    private static readonly DnsAddressFamily[] Families =
    [
        DnsAddressFamily.Ipv4,
        DnsAddressFamily.Ipv6,
    ];

    private readonly IDnsSettingsPlatform _platform;
    private readonly IDnsTransactionCheckpointSink _checkpointSink;

    public DnsSettingsTransactionCoordinator(
        IDnsSettingsPlatform platform,
        IDnsTransactionCheckpointSink checkpointSink)
    {
        ArgumentNullException.ThrowIfNull(platform);
        ArgumentNullException.ThrowIfNull(checkpointSink);
        _platform = platform;
        _checkpointSink = checkpointSink;
    }

    public async ValueTask<DnsTransactionCheckpoint> ApplyLoopbackAsync(
        IEnumerable<Guid> interfaceGuids,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(interfaceGuids);
        var targets = interfaceGuids.Distinct().ToArray();
        if (targets.Length == 0 || targets.Any(static item => item == Guid.Empty))
        {
            throw new ArgumentException(
                "At least one non-empty interface GUID is required.",
                nameof(interfaceGuids));
        }

        var interfaces = ImmutableArray.CreateBuilder<DnsManagedInterfaceCheckpoint>(
            targets.Length);
        foreach (var interfaceGuid in targets)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var baseline = await _platform.CaptureAsync(
                interfaceGuid,
                cancellationToken).ConfigureAwait(false);
            EnsureCompleteSnapshot(interfaceGuid, baseline);
            interfaces.Add(CreateInterfaceCheckpoint(baseline));
        }

        var now = DateTimeOffset.UtcNow;
        var checkpoint = new DnsTransactionCheckpoint
        {
            SchemaVersion = DnsTransactionCheckpoint.CurrentSchemaVersion,
            TransactionId = Guid.NewGuid(),
            Revision = 0,
            Phase = DnsTransactionPhase.BaselineCaptured,
            CreatedAt = now,
            UpdatedAt = now,
            Interfaces = interfaces.MoveToImmutable(),
        };

        // This persistence is the hard journal-before-mutation barrier.
        await _checkpointSink.PersistAsync(checkpoint, cancellationToken)
            .ConfigureAwait(false);
        checkpoint = await PersistPhaseAsync(
            checkpoint,
            DnsTransactionPhase.Applying,
            cancellationToken).ConfigureAwait(false);

        try
        {
            for (var interfaceIndex = 0;
                interfaceIndex < checkpoint.Interfaces.Length;
                interfaceIndex++)
            {
                foreach (var family in Families)
                {
                    checkpoint = await PersistFamilyAsync(
                        checkpoint,
                        interfaceIndex,
                        family,
                        static item => item with
                        {
                            Status = DnsFamilyMutationStatus.MutationStarted,
                            OutcomeCode = "dns-mutation-started",
                        },
                        cancellationToken).ConfigureAwait(false);

                    var target = checkpoint.Interfaces[interfaceIndex];
                    var familyCheckpoint = target.GetFamily(family);
                    var intended = familyCheckpoint.IntendedApplied;
                    var current = (await _platform.CaptureAsync(
                        target.InterfaceGuid,
                        cancellationToken).ConfigureAwait(false)).GetFamily(family);
                    var comparer = DnsManagedFamilySettingsComparer.Instance;
                    if (comparer.Equals(current, intended))
                    {
                        checkpoint = await PersistFamilyAsync(
                            checkpoint,
                            interfaceIndex,
                            family,
                            item => item with
                            {
                                Applied = current,
                                Current = current,
                                Status = DnsFamilyMutationStatus.Applied,
                                OutcomeCode = "dns-already-applied-before-write",
                            },
                            cancellationToken).ConfigureAwait(false);
                        continue;
                    }

                    if (!comparer.Equals(current, familyCheckpoint.Baseline))
                    {
                        checkpoint = await PersistFamilyAsync(
                            checkpoint,
                            interfaceIndex,
                            family,
                            item => item with
                            {
                                Current = current,
                                Status = DnsFamilyMutationStatus.Conflict,
                                OutcomeCode = "dns-external-drift-before-apply",
                            },
                            cancellationToken).ConfigureAwait(false);
                        throw new InvalidOperationException(
                            "DNS changed after baseline capture; the external state was preserved.");
                    }

                    await _platform.WriteManagedSettingsAsync(
                        target.InterfaceGuid,
                        intended,
                        cancellationToken).ConfigureAwait(false);
                    var observed = (await _platform.CaptureAsync(
                        target.InterfaceGuid,
                        cancellationToken).ConfigureAwait(false)).GetFamily(family);
                    if (!DnsManagedFamilySettingsComparer.Instance.Equals(
                        observed,
                        intended))
                    {
                        throw new InvalidOperationException(
                            "The DNS write did not produce the intended managed settings.");
                    }

                    checkpoint = await PersistFamilyAsync(
                        checkpoint,
                        interfaceIndex,
                        family,
                        item => item with
                        {
                            Applied = observed,
                            Current = observed,
                            Status = DnsFamilyMutationStatus.Applied,
                            OutcomeCode = "dns-applied",
                        },
                        cancellationToken).ConfigureAwait(false);
                }
            }

            return await PersistPhaseAsync(
                checkpoint,
                DnsTransactionPhase.Applied,
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (!IsFatal(exception))
        {
            var compensation = await CompensateAsync(checkpoint)
                .ConfigureAwait(false);
            throw new DnsTransactionException(
                compensation.Phase == DnsTransactionPhase.Compensated
                    ? "dns-apply-failed-compensated"
                    : "dns-apply-failed-recovery-conflict",
                compensation,
                exception);
        }
    }

    public async ValueTask<DnsTransactionCheckpoint> RestoreAsync(
        DnsTransactionCheckpoint checkpoint,
        CancellationToken cancellationToken = default)
    {
        EnsureValidCheckpoint(checkpoint);
        var planned = checkpoint.Interfaces.ToBuilder();
        for (var interfaceIndex = 0; interfaceIndex < planned.Count; interfaceIndex++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var target = planned[interfaceIndex];
            var current = await _platform.CaptureAsync(
                target.InterfaceGuid,
                cancellationToken).ConfigureAwait(false);
            foreach (var family in Families)
            {
                var familyCheckpoint = target.GetFamily(family);
                var currentFamily = current.GetFamily(family);
                var decision = DnsThreeWayRestorePlanner.Decide(
                    familyCheckpoint.Baseline,
                    familyCheckpoint.EffectiveApplied,
                    currentFamily);
                familyCheckpoint = familyCheckpoint with
                {
                    Current = currentFamily,
                    Status = decision.Action switch
                    {
                        DnsRestoreAction.NoAction => DnsFamilyMutationStatus.NoAction,
                        DnsRestoreAction.RestoreBaseline =>
                            DnsFamilyMutationStatus.RestorePlanned,
                        DnsRestoreAction.PreserveCurrentAndReportConflict =>
                            DnsFamilyMutationStatus.Conflict,
                        _ => throw new InvalidOperationException(
                            "The DNS restore action is invalid."),
                    },
                    OutcomeCode = decision.Action switch
                    {
                        DnsRestoreAction.NoAction => "dns-already-baseline",
                        DnsRestoreAction.RestoreBaseline => "dns-restore-planned",
                        DnsRestoreAction.PreserveCurrentAndReportConflict =>
                            "dns-external-drift-conflict",
                        _ => "dns-invalid-restore-action",
                    },
                };
                target = target.WithFamily(family, familyCheckpoint);
            }

            planned[interfaceIndex] = target;
        }

        checkpoint = await PersistAsync(
            checkpoint with
            {
                Phase = DnsTransactionPhase.RestorePlanning,
                Interfaces = planned.ToImmutable(),
            },
            cancellationToken).ConfigureAwait(false);
        checkpoint = await PersistPhaseAsync(
            checkpoint,
            DnsTransactionPhase.Restoring,
            cancellationToken).ConfigureAwait(false);

        // Recovery is intentionally non-cancellable after the durable
        // Restoring checkpoint has been committed.
        var restoreToken = CancellationToken.None;

        for (var interfaceIndex = 0;
            interfaceIndex < checkpoint.Interfaces.Length;
            interfaceIndex++)
        {
            foreach (var family in Families)
            {
                if (checkpoint.Interfaces[interfaceIndex].GetFamily(family).Status
                    != DnsFamilyMutationStatus.RestorePlanned)
                {
                    continue;
                }

                checkpoint = await PersistFamilyAsync(
                    checkpoint,
                    interfaceIndex,
                    family,
                    static item => item with
                    {
                        Status = DnsFamilyMutationStatus.RestoreStarted,
                        OutcomeCode = "dns-restore-started",
                    },
                    restoreToken).ConfigureAwait(false);
                var target = checkpoint.Interfaces[interfaceIndex];
                var familyCheckpoint = target.GetFamily(family);
                try
                {
                    var current = (await _platform.CaptureAsync(
                        target.InterfaceGuid,
                        restoreToken).ConfigureAwait(false)).GetFamily(family);
                    var decision = DnsThreeWayRestorePlanner.Decide(
                        familyCheckpoint.Baseline,
                        familyCheckpoint.EffectiveApplied,
                        current);
                    if (decision.Action == DnsRestoreAction.NoAction)
                    {
                        checkpoint = await PersistFamilyAsync(
                            checkpoint,
                            interfaceIndex,
                            family,
                            item => item with
                            {
                                Current = current,
                                Status = DnsFamilyMutationStatus.NoAction,
                                OutcomeCode = "dns-already-baseline-before-write",
                            },
                            restoreToken).ConfigureAwait(false);
                        continue;
                    }

                    if (decision.Action
                        == DnsRestoreAction.PreserveCurrentAndReportConflict)
                    {
                        checkpoint = await PersistFamilyAsync(
                            checkpoint,
                            interfaceIndex,
                            family,
                            item => item with
                            {
                                Current = current,
                                Status = DnsFamilyMutationStatus.Conflict,
                                OutcomeCode = "dns-external-drift-before-restore",
                            },
                            restoreToken).ConfigureAwait(false);
                        continue;
                    }

                    await _platform.WriteManagedSettingsAsync(
                        target.InterfaceGuid,
                        familyCheckpoint.Baseline,
                        restoreToken).ConfigureAwait(false);
                    var observed = (await _platform.CaptureAsync(
                        target.InterfaceGuid,
                        restoreToken).ConfigureAwait(false)).GetFamily(family);
                    var restored = DnsManagedFamilySettingsComparer.Instance.Equals(
                        observed,
                        familyCheckpoint.Baseline);
                    checkpoint = await PersistFamilyAsync(
                        checkpoint,
                        interfaceIndex,
                        family,
                        item => item with
                        {
                            Current = observed,
                            Status = restored
                                ? DnsFamilyMutationStatus.Restored
                                : DnsFamilyMutationStatus.Conflict,
                            OutcomeCode = restored
                                ? "dns-restored"
                                : "dns-restore-verification-conflict",
                        },
                        restoreToken).ConfigureAwait(false);
                }
                catch (Exception exception) when (!IsFatal(exception))
                {
                    checkpoint = await PersistFamilyAsync(
                        checkpoint,
                        interfaceIndex,
                        family,
                        static item => item with
                        {
                            Status = DnsFamilyMutationStatus.Conflict,
                            OutcomeCode = "dns-restore-write-failed",
                        },
                        CancellationToken.None).ConfigureAwait(false);
                }
            }
        }

        var hasConflict = checkpoint.Interfaces.Any(static item =>
            item.Ipv4.Status == DnsFamilyMutationStatus.Conflict
            || item.Ipv6.Status == DnsFamilyMutationStatus.Conflict);
        return await PersistPhaseAsync(
            checkpoint,
            hasConflict ? DnsTransactionPhase.Conflict : DnsTransactionPhase.Restored,
            restoreToken).ConfigureAwait(false);
    }

    private async ValueTask<DnsTransactionCheckpoint> CompensateAsync(
        DnsTransactionCheckpoint checkpoint)
    {
        checkpoint = await TryPersistPhaseAsync(
            checkpoint,
            DnsTransactionPhase.Compensating).ConfigureAwait(false);
        var hasConflict = HasConflict(checkpoint);

        for (var interfaceIndex = checkpoint.Interfaces.Length - 1;
            interfaceIndex >= 0;
            interfaceIndex--)
        {
            for (var familyIndex = Families.Length - 1; familyIndex >= 0; familyIndex--)
            {
                var family = Families[familyIndex];
                var familyCheckpoint = checkpoint.Interfaces[interfaceIndex]
                    .GetFamily(family);
                if (familyCheckpoint.Status is not (
                    DnsFamilyMutationStatus.MutationStarted
                    or DnsFamilyMutationStatus.Applied))
                {
                    continue;
                }

                checkpoint = await TryPersistFamilyAsync(
                    checkpoint,
                    interfaceIndex,
                    family,
                    static item => item with
                    {
                        Status = DnsFamilyMutationStatus.CompensationStarted,
                        OutcomeCode = "dns-compensation-started",
                    }).ConfigureAwait(false);
                var target = checkpoint.Interfaces[interfaceIndex];
                familyCheckpoint = target.GetFamily(family);
                try
                {
                    var current = (await _platform.CaptureAsync(
                        target.InterfaceGuid,
                        CancellationToken.None).ConfigureAwait(false)).GetFamily(family);
                    var decision = DnsThreeWayRestorePlanner.Decide(
                        familyCheckpoint.Baseline,
                        familyCheckpoint.EffectiveApplied,
                        current);
                    if (decision.Action == DnsRestoreAction.NoAction)
                    {
                        checkpoint = await TryPersistFamilyAsync(
                            checkpoint,
                            interfaceIndex,
                            family,
                            item => item with
                            {
                                Current = current,
                                Status = DnsFamilyMutationStatus.Compensated,
                                OutcomeCode = "dns-already-baseline-before-compensation",
                            }).ConfigureAwait(false);
                        continue;
                    }

                    if (decision.Action
                        == DnsRestoreAction.PreserveCurrentAndReportConflict)
                    {
                        hasConflict = true;
                        checkpoint = await TryPersistFamilyAsync(
                            checkpoint,
                            interfaceIndex,
                            family,
                            item => item with
                            {
                                Current = current,
                                Status = DnsFamilyMutationStatus.Conflict,
                                OutcomeCode = "dns-external-drift-before-compensation",
                            }).ConfigureAwait(false);
                        continue;
                    }

                    await _platform.WriteManagedSettingsAsync(
                        target.InterfaceGuid,
                        familyCheckpoint.Baseline,
                        CancellationToken.None).ConfigureAwait(false);
                    var observed = (await _platform.CaptureAsync(
                        target.InterfaceGuid,
                        CancellationToken.None).ConfigureAwait(false)).GetFamily(family);
                    var restored = DnsManagedFamilySettingsComparer.Instance.Equals(
                        observed,
                        familyCheckpoint.Baseline);
                    hasConflict |= !restored;
                    checkpoint = await TryPersistFamilyAsync(
                        checkpoint,
                        interfaceIndex,
                        family,
                        item => item with
                        {
                            Current = observed,
                            Status = restored
                                ? DnsFamilyMutationStatus.Compensated
                                : DnsFamilyMutationStatus.Conflict,
                            OutcomeCode = restored
                                ? "dns-compensated"
                                : "dns-compensation-verification-conflict",
                        }).ConfigureAwait(false);
                }
                catch (Exception exception) when (!IsFatal(exception))
                {
                    hasConflict = true;
                    checkpoint = await TryPersistFamilyAsync(
                        checkpoint,
                        interfaceIndex,
                        family,
                        static item => item with
                        {
                            Status = DnsFamilyMutationStatus.Conflict,
                            OutcomeCode = "dns-compensation-write-failed",
                        }).ConfigureAwait(false);
                }
            }
        }

        return await TryPersistPhaseAsync(
            checkpoint,
            hasConflict ? DnsTransactionPhase.Conflict : DnsTransactionPhase.Compensated)
            .ConfigureAwait(false);
    }

    private static bool HasConflict(DnsTransactionCheckpoint checkpoint)
    {
        return checkpoint.Interfaces.Any(static item =>
            item.Ipv4.Status == DnsFamilyMutationStatus.Conflict
            || item.Ipv6.Status == DnsFamilyMutationStatus.Conflict);
    }

    private async ValueTask<DnsTransactionCheckpoint> PersistFamilyAsync(
        DnsTransactionCheckpoint checkpoint,
        int interfaceIndex,
        DnsAddressFamily family,
        Func<DnsManagedFamilyCheckpoint, DnsManagedFamilyCheckpoint> update,
        CancellationToken cancellationToken)
    {
        var interfaces = checkpoint.Interfaces.ToBuilder();
        var target = interfaces[interfaceIndex];
        interfaces[interfaceIndex] = target.WithFamily(
            family,
            update(target.GetFamily(family)));
        return await PersistAsync(
            checkpoint with { Interfaces = interfaces.ToImmutable() },
            cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<DnsTransactionCheckpoint> TryPersistFamilyAsync(
        DnsTransactionCheckpoint checkpoint,
        int interfaceIndex,
        DnsAddressFamily family,
        Func<DnsManagedFamilyCheckpoint, DnsManagedFamilyCheckpoint> update)
    {
        try
        {
            return await PersistFamilyAsync(
                checkpoint,
                interfaceIndex,
                family,
                update,
                CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception exception) when (!IsFatal(exception))
        {
            var interfaces = checkpoint.Interfaces.ToBuilder();
            var target = interfaces[interfaceIndex];
            interfaces[interfaceIndex] = target.WithFamily(
                family,
                update(target.GetFamily(family)));
            return checkpoint with { Interfaces = interfaces.ToImmutable() };
        }
    }

    private ValueTask<DnsTransactionCheckpoint> PersistPhaseAsync(
        DnsTransactionCheckpoint checkpoint,
        DnsTransactionPhase phase,
        CancellationToken cancellationToken)
    {
        return PersistAsync(
            checkpoint with { Phase = phase },
            cancellationToken);
    }

    private async ValueTask<DnsTransactionCheckpoint> TryPersistPhaseAsync(
        DnsTransactionCheckpoint checkpoint,
        DnsTransactionPhase phase)
    {
        try
        {
            return await PersistPhaseAsync(
                checkpoint,
                phase,
                CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception exception) when (!IsFatal(exception))
        {
            return checkpoint with { Phase = phase };
        }
    }

    private async ValueTask<DnsTransactionCheckpoint> PersistAsync(
        DnsTransactionCheckpoint checkpoint,
        CancellationToken cancellationToken)
    {
        var persisted = checkpoint with
        {
            Revision = checked(checkpoint.Revision + 1),
            UpdatedAt = DateTimeOffset.UtcNow,
        };
        await _checkpointSink.PersistAsync(persisted, cancellationToken)
            .ConfigureAwait(false);
        return persisted;
    }

    private static DnsManagedInterfaceCheckpoint CreateInterfaceCheckpoint(
        DnsInterfaceSettingsSnapshot baseline)
    {
        return new DnsManagedInterfaceCheckpoint
        {
            InterfaceGuid = baseline.InterfaceGuid,
            Ipv4 = CreateFamilyCheckpoint(baseline.Ipv4),
            Ipv6 = CreateFamilyCheckpoint(baseline.Ipv6),
        };
    }

    private static DnsManagedFamilyCheckpoint CreateFamilyCheckpoint(
        DnsInterfaceFamilySettingsSnapshot baseline)
    {
        return new DnsManagedFamilyCheckpoint
        {
            Baseline = baseline,
            IntendedApplied = DnsLoopbackSettings.CreateIntendedApplied(baseline),
            Status = DnsFamilyMutationStatus.BaselineCaptured,
            OutcomeCode = "dns-baseline-captured",
        };
    }

    private static void EnsureCompleteSnapshot(
        Guid requestedGuid,
        DnsInterfaceSettingsSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (snapshot.InterfaceGuid != requestedGuid
            || snapshot.Ipv4.AddressFamily != DnsAddressFamily.Ipv4
            || snapshot.Ipv6.AddressFamily != DnsAddressFamily.Ipv6
            || snapshot.Ipv4.ApiVersion != snapshot.Ipv6.ApiVersion)
        {
            throw new InvalidOperationException(
                "The DNS baseline is incomplete or inconsistent.");
        }
    }

    private static void EnsureValidCheckpoint(DnsTransactionCheckpoint checkpoint)
    {
        ArgumentNullException.ThrowIfNull(checkpoint);
        if (checkpoint.SchemaVersion != DnsTransactionCheckpoint.CurrentSchemaVersion
            || checkpoint.TransactionId == Guid.Empty
            || checkpoint.Interfaces.IsDefaultOrEmpty
            || checkpoint.Interfaces.Length > 64
            || checkpoint.UpdatedAt < checkpoint.CreatedAt
            || checkpoint.Interfaces.Any(static item => item.InterfaceGuid == Guid.Empty)
            || checkpoint.Interfaces.Select(static item => item.InterfaceGuid)
                .Distinct().Count() != checkpoint.Interfaces.Length)
        {
            throw new ArgumentException(
                "The DNS transaction checkpoint is invalid.",
                nameof(checkpoint));
        }

        foreach (var item in checkpoint.Interfaces)
        {
            EnsureValidFamilyCheckpoint(item.Ipv4, DnsAddressFamily.Ipv4);
            EnsureValidFamilyCheckpoint(item.Ipv6, DnsAddressFamily.Ipv6);
        }
    }

    private static void EnsureValidFamilyCheckpoint(
        DnsManagedFamilyCheckpoint checkpoint,
        DnsAddressFamily expectedFamily)
    {
        ArgumentNullException.ThrowIfNull(checkpoint);
        ArgumentNullException.ThrowIfNull(checkpoint.Baseline);
        ArgumentNullException.ThrowIfNull(checkpoint.IntendedApplied);
        if (checkpoint.Baseline.AddressFamily != expectedFamily
            || checkpoint.IntendedApplied.AddressFamily != expectedFamily
            || checkpoint.Baseline.ApiVersion is not (
                DnsInterfaceSettingsApiVersion.Version3
                or DnsInterfaceSettingsApiVersion.Version4)
            || checkpoint.Baseline.ApiVersion != checkpoint.IntendedApplied.ApiVersion
            || !DnsLoopbackSettings.IsApplied(checkpoint.IntendedApplied)
            || checkpoint.Applied is { AddressFamily: var appliedFamily }
                && appliedFamily != expectedFamily
            || checkpoint.Current is { AddressFamily: var currentFamily }
                && currentFamily != expectedFamily
            || string.IsNullOrWhiteSpace(checkpoint.OutcomeCode)
            || checkpoint.OutcomeCode.Length > 128)
        {
            throw new ArgumentException("A DNS family checkpoint is invalid.");
        }
    }

    private static bool IsFatal(Exception exception)
    {
        return exception is OutOfMemoryException
            or StackOverflowException
            or AccessViolationException;
    }
}
