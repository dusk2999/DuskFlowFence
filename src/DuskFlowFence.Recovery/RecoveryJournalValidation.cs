using System.Collections.Immutable;
using System.Security.Cryptography;

namespace DuskFlowFence.Recovery;

public sealed class RecoveryJournalException : Exception
{
    public RecoveryJournalException(string message)
        : base(message)
    {
    }

    public RecoveryJournalException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

public static class RecoveryJournalValidation
{
    public const int MaximumEvents = 512;

    public static void EnsureValid(RecoveryJournal journal)
    {
        ArgumentNullException.ThrowIfNull(journal);

        if (journal.SchemaVersion != RecoveryJournal.CurrentSchemaVersion)
        {
            throw new RecoveryJournalException("The recovery journal schema is unsupported.");
        }

        if (journal.TransactionId == Guid.Empty)
        {
            throw new RecoveryJournalException("The transaction identifier is missing.");
        }

        if (!HasValidNonce(journal.SessionNonce))
        {
            throw new RecoveryJournalException("The session nonce is invalid.");
        }

        ArgumentNullException.ThrowIfNull(journal.Baseline);
        ArgumentNullException.ThrowIfNull(journal.Baseline.V2rayN);
        ArgumentNullException.ThrowIfNull(journal.Applied);
        if (journal.UpdatedAt < journal.CreatedAt)
        {
            throw new RecoveryJournalException("The recovery journal timestamps are inconsistent.");
        }

        if (journal.Events.IsDefaultOrEmpty
            || journal.Events.Length > MaximumEvents
            || journal.Events[0].Sequence != 0
            || journal.Events[^1].Sequence != journal.Revision)
        {
            throw new RecoveryJournalException("The recovery journal event sequence is invalid.");
        }

        for (var index = 0; index < journal.Events.Length; index++)
        {
            var item = journal.Events[index];
            if (item.Sequence != checked((ulong)index)
                || string.IsNullOrWhiteSpace(item.Code)
                || item.Code.Length > 128
                || item.RecordedAt < journal.CreatedAt
                || item.RecordedAt > journal.UpdatedAt)
            {
                throw new RecoveryJournalException("A recovery journal event is invalid.");
            }

            if (index > 0 && journal.Events[index - 1].Stage != item.Stage)
            {
                EnsureTransitionAllowed(journal.Events[index - 1].Stage, item.Stage);
            }
        }

        if (journal.Events[^1].Stage != journal.Stage)
        {
            throw new RecoveryJournalException(
                "The recovery journal stage does not match its last event.");
        }

        EnsureNoSensitiveConfiguration(journal.Baseline.V2rayN);
        EnsureValidArtifacts(journal.Applied.ManagedArtifacts);
        EnsureValidSupervisionState(journal.Applied);
        if (journal.Applied.WfpFilterIds.IsDefault
            || journal.Applied.WfpFilterIds.Any(static id => id == 0)
            || journal.Applied.WfpFilterIds.Distinct().Count()
                != journal.Applied.WfpFilterIds.Length)
        {
            throw new RecoveryJournalException(
                "The recorded WFP filter identifiers are invalid.");
        }

        if (journal.Applied.ManagedChildProcesses.IsDefault
            || journal.Applied.ManagedChildProcesses.Any(static child =>
                child.ProcessId <= 0
                || string.IsNullOrWhiteSpace(child.Kind)
                || !Path.IsPathFullyQualified(child.ExecutablePath)
                || !IsSha256(child.ExecutableSha256)
                || child.StartedAtUtc == default)
            || journal.Applied.ManagedChildProcesses
                .Select(static child => child.ProcessId)
                .Distinct().Count()
                != journal.Applied.ManagedChildProcesses.Length)
        {
            throw new RecoveryJournalException(
                "The recorded managed child process identities are invalid.");
        }
    }

    public static void EnsureTransitionAllowed(
        RecoveryStage current,
        RecoveryStage next)
    {
        var allowed = next switch
        {
            RecoveryStage.ArmingGuardInstalled => current == RecoveryStage.BaselineCaptured,
            RecoveryStage.HelpersStarted => current == RecoveryStage.ArmingGuardInstalled,
            RecoveryStage.RuntimeConfigurationPatched => current == RecoveryStage.HelpersStarted,
            RecoveryStage.DnsApplied => current == RecoveryStage.RuntimeConfigurationPatched,
            RecoveryStage.Active => current == RecoveryStage.DnsApplied,
            RecoveryStage.Recovering => current is not RecoveryStage.Restored,
            RecoveryStage.Restored => current == RecoveryStage.Recovering,
            RecoveryStage.Conflict => current is not RecoveryStage.Restored,
            _ => false,
        };

        if (!allowed)
        {
            throw new RecoveryJournalException(
                $"The recovery transition from {current} to {next} is not allowed.");
        }
    }

    private static bool HasValidNonce(string nonce)
    {
        try
        {
            return Convert.FromBase64String(nonce).Length == 32;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static void EnsureNoSensitiveConfiguration(V2rayNRuntimeBaseline baseline)
    {
        if (string.IsNullOrWhiteSpace(baseline.ExecutablePath)
            || string.IsNullOrWhiteSpace(baseline.FileVersion)
            || string.IsNullOrWhiteSpace(baseline.CoreType))
        {
            throw new RecoveryJournalException("The v2rayN runtime baseline is invalid.");
        }

        if (baseline.GeneratedConfigurationCaptured
            ? string.IsNullOrWhiteSpace(baseline.GeneratedConfigurationPath)
                || !IsSha256(baseline.GeneratedConfigurationSha256)
            : baseline.GeneratedConfigurationPath.Length != 0
                || baseline.GeneratedConfigurationSha256.Length != 0)
        {
            throw new RecoveryJournalException(
                "The v2rayN generated configuration baseline is inconsistent.");
        }

        if (baseline.GeneratedConfigurationSha256.Contains('{', StringComparison.Ordinal)
            || baseline.GeneratedConfigurationSha256.Contains('"', StringComparison.Ordinal))
        {
            throw new RecoveryJournalException(
                "The recovery journal must contain a configuration hash, not configuration content.");
        }
    }

    private static void EnsureValidArtifacts(ImmutableArray<ManagedArtifact> artifacts)
    {
        foreach (var artifact in artifacts)
        {
            if (!Path.IsPathFullyQualified(artifact.Path)
                || !IsSha256(artifact.Sha256)
                || string.IsNullOrWhiteSpace(artifact.Purpose)
                || artifact.Purpose.Length > 128)
            {
                throw new RecoveryJournalException("A managed artifact entry is invalid.");
            }
        }
    }

    private static void EnsureValidSupervisionState(AppliedProtectionState applied)
    {
        if (applied.CoreBinarySwap is { } core
            && (core.TransactionId == Guid.Empty
                || string.IsNullOrWhiteSpace(core.CoreKind)
                || string.IsNullOrWhiteSpace(core.V2rayNVersion)
                || !Path.IsPathFullyQualified(core.CorePath)
                || !Path.IsPathFullyQualified(core.BackupPath)
                || !IsSha256(core.BaselineSha256)
                || !IsSha256(core.AppliedSha256)
                || string.IsNullOrWhiteSpace(core.Stage)
                || core.WrittenAtUtc == default
                || (core.CurrentSha256 is not null && !IsSha256(core.CurrentSha256))))
        {
            throw new RecoveryJournalException(
                "The recorded core binary swap state is invalid.");
        }

        if (applied.CoreShimSessionFile is { } session
            && !IsValidCoreShimSession(session))
        {
            throw new RecoveryJournalException(
                "The recorded CoreShim session file state is invalid.");
        }

        if (applied.CoreShimSessionFile is { } recordedSession
            && applied.CoreBinarySwap is { } recordedCore
            && !string.Equals(
                Path.GetFullPath(recordedSession.Path),
                Path.GetFullPath(recordedCore.CorePath)
                    + ".duskflowfence-session.json",
                StringComparison.OrdinalIgnoreCase))
        {
            throw new RecoveryJournalException(
                "The recorded CoreShim session path does not match the swapped core slot.");
        }
    }

    private static bool IsValidCoreShimSession(
        CoreShimSessionFileRecoveryState session)
    {
        if (!Path.IsPathFullyQualified(session.Path)
            || !Path.GetFileName(session.Path).EndsWith(
                ".duskflowfence-session.json",
                StringComparison.OrdinalIgnoreCase)
            || session.Generation <= 0)
        {
            return false;
        }

        return session.Stage switch
        {
            // Legacy schema-v1 entries had no Stage/ExpectedSha256 and were
            // always written after creation.
            null => IsSha256(session.AppliedSha256)
                && session.ExpectedSha256 is null,
            CoreShimSessionFileRecoveryStage.Prepared =>
                session.AppliedSha256 is null
                && IsSha256(session.ExpectedSha256),
            CoreShimSessionFileRecoveryStage.Applied =>
                IsSha256(session.AppliedSha256)
                && IsSha256(session.ExpectedSha256)
                && string.Equals(
                    session.AppliedSha256,
                    session.ExpectedSha256,
                    StringComparison.OrdinalIgnoreCase),
            _ => false,
        };
    }

    private static bool IsSha256(string? value)
    {
        return value is not null
            && value.Length == SHA256.HashSizeInBytes * 2
            && value.All(static character =>
                character is >= '0' and <= '9'
                    or >= 'a' and <= 'f'
                    or >= 'A' and <= 'F');
    }
}
