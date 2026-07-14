using System.Collections.Immutable;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DuskFlowFence.Recovery;

public interface IJournalFileProtector
{
    void Protect(string path);
}

public interface IRecoveryJournalStore
{
    ValueTask<RecoveryJournal?> LoadAsync(
        CancellationToken cancellationToken = default);

    ValueTask CreateAsync(
        RecoveryJournal journal,
        CancellationToken cancellationToken = default);

    ValueTask<RecoveryJournal> AppendEventAsync(
        Guid transactionId,
        ulong expectedRevision,
        RecoveryEventKind eventKind,
        RecoveryStage nextStage,
        string code,
        AppliedProtectionState? applied = null,
        CancellationToken cancellationToken = default);

    ValueTask DeleteRestoredAsync(
        Guid transactionId,
        ulong expectedRevision,
        CancellationToken cancellationToken = default);
}

public sealed class AtomicRecoveryJournalStore : IRecoveryJournalStore, IAsyncDisposable
{
    private const long MaximumJournalBytes = 1024 * 1024;
    private static readonly JsonSerializerOptions SerializerOptions = CreateSerializerOptions();
    private readonly string _journalPath;
    private readonly IJournalFileProtector _fileProtector;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private bool _disposed;

    public AtomicRecoveryJournalStore(
        string journalPath,
        IJournalFileProtector fileProtector)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);
        ArgumentNullException.ThrowIfNull(fileProtector);
        if (!Path.IsPathFullyQualified(journalPath))
        {
            throw new ArgumentException(
                "The recovery journal path must be absolute.",
                nameof(journalPath));
        }

        _journalPath = Path.GetFullPath(journalPath);
        _fileProtector = fileProtector;
    }

    public async ValueTask<RecoveryJournal?> LoadAsync(
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await LoadUnsafeAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask CreateAsync(
        RecoveryJournal journal,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(journal);
        RecoveryJournalValidation.EnsureValid(journal);
        if (journal.Stage != RecoveryStage.BaselineCaptured || journal.Revision != 0)
        {
            throw new RecoveryJournalException(
                "A new journal must contain only the captured baseline.");
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (File.Exists(_journalPath))
            {
                throw new RecoveryJournalException(
                    "An unfinished recovery journal already exists and must be recovered first.");
            }

            await WriteUnsafeAsync(journal, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask<RecoveryJournal> AppendEventAsync(
        Guid transactionId,
        ulong expectedRevision,
        RecoveryEventKind eventKind,
        RecoveryStage nextStage,
        string code,
        AppliedProtectionState? applied = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (string.IsNullOrWhiteSpace(code) || code.Length > 128)
        {
            throw new ArgumentException("The recovery event code is invalid.", nameof(code));
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var current = await LoadUnsafeAsync(cancellationToken).ConfigureAwait(false)
                ?? throw new RecoveryJournalException("The recovery journal does not exist.");
            if (current.TransactionId != transactionId
                || current.Revision != expectedRevision)
            {
                throw new RecoveryJournalException(
                    "The recovery journal changed before the requested update.");
            }

            if (current.Stage != nextStage)
            {
                RecoveryJournalValidation.EnsureTransitionAllowed(current.Stage, nextStage);
            }
            else if (eventKind == RecoveryEventKind.StageChanged)
            {
                throw new RecoveryJournalException(
                    "A stage-change event must move to a different stage.");
            }
            if (current.Events.Length >= RecoveryJournalValidation.MaximumEvents)
            {
                throw new RecoveryJournalException("The recovery journal event limit was reached.");
            }

            var timestamp = DateTimeOffset.UtcNow;
            var nextRevision = checked(current.Revision + 1);
            var updated = current with
            {
                Revision = nextRevision,
                Stage = nextStage,
                UpdatedAt = timestamp,
                Applied = applied ?? current.Applied,
                Events = current.Events.Add(new RecoveryJournalEvent(
                    nextRevision,
                    eventKind,
                    nextStage,
                    timestamp,
                    code)),
            };
            RecoveryJournalValidation.EnsureValid(updated);
            await WriteUnsafeAsync(updated, cancellationToken).ConfigureAwait(false);
            return updated;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask DeleteRestoredAsync(
        Guid transactionId,
        ulong expectedRevision,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var current = await LoadUnsafeAsync(cancellationToken).ConfigureAwait(false)
                ?? throw new RecoveryJournalException("The recovery journal does not exist.");
            if (current.TransactionId != transactionId
                || current.Revision != expectedRevision
                || current.Stage != RecoveryStage.Restored)
            {
                throw new RecoveryJournalException(
                    "Only the matching, fully restored journal may be deleted.");
            }

            File.Delete(_journalPath);
        }
        finally
        {
            _gate.Release();
        }
    }

    public ValueTask DisposeAsync()
    {
        if (!_disposed)
        {
            _disposed = true;
            _gate.Dispose();
        }

        return ValueTask.CompletedTask;
    }

    private async ValueTask<RecoveryJournal?> LoadUnsafeAsync(
        CancellationToken cancellationToken)
    {
        if (!File.Exists(_journalPath))
        {
            return null;
        }

        var fileInfo = new FileInfo(_journalPath);
        if (fileInfo.Length is <= 0 or > MaximumJournalBytes)
        {
            throw new RecoveryJournalException("The recovery journal size is invalid.");
        }

        try
        {
            await using var stream = new FileStream(
                _journalPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                4096,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            var journal = await JsonSerializer.DeserializeAsync<RecoveryJournal>(
                stream,
                SerializerOptions,
                cancellationToken).ConfigureAwait(false)
                ?? throw new RecoveryJournalException("The recovery journal is empty.");
            RecoveryJournalValidation.EnsureValid(journal);
            return journal;
        }
        catch (JsonException exception)
        {
            throw new RecoveryJournalException(
                "The recovery journal is corrupt.",
                exception);
        }
    }

    private async ValueTask WriteUnsafeAsync(
        RecoveryJournal journal,
        CancellationToken cancellationToken)
    {
        var directory = Path.GetDirectoryName(_journalPath)
            ?? throw new RecoveryJournalException("The recovery journal directory is invalid.");
        Directory.CreateDirectory(directory);
        var temporaryPath = Path.Combine(
            directory,
            $".{Path.GetFileName(_journalPath)}.{Guid.NewGuid():N}.tmp");

        try
        {
            await using (var stream = new FileStream(
                temporaryPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                4096,
                FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await JsonSerializer.SerializeAsync(
                    stream,
                    journal,
                    SerializerOptions,
                    cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }

            _fileProtector.Protect(temporaryPath);
            File.Move(temporaryPath, _journalPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporaryPath))
            {
                File.Delete(temporaryPath);
            }
        }
    }

    private static JsonSerializerOptions CreateSerializerOptions()
    {
        return new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            WriteIndented = true,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        };
    }
}
