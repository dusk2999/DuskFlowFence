using System.Text.Json;
using System.Text.Json.Serialization;
using DuskFlowFence.Network.Abstractions.Dns;
using DuskFlowFence.Recovery;

namespace DuskFlowFence.Recovery.Windows;

public interface IProtectedFileAccessValidator
{
    void Validate(string path);
}

public interface IDnsTransactionCheckpointStore : IDnsTransactionCheckpointSink
{
    ValueTask<DnsTransactionCheckpoint?> LoadAsync(
        CancellationToken cancellationToken = default);

    ValueTask DeleteRestoredAsync(
        Guid transactionId,
        ulong expectedRevision,
        CancellationToken cancellationToken = default);
}

public sealed class DnsCheckpointStoreException : Exception
{
    public DnsCheckpointStoreException(string message)
        : base(message)
    {
    }

    public DnsCheckpointStoreException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// Durable write-through store for the complete DNS transaction checkpoint.
/// It deliberately lives above Network.Abstractions to avoid reducing the
/// rich v3/v4 DNS snapshots to the legacy recovery summary model.
/// </summary>
public sealed class AtomicDnsTransactionCheckpointStore :
    IDnsTransactionCheckpointStore,
    IAsyncDisposable
{
    private const long MaximumCheckpointBytes = 4 * 1024 * 1024;
    private static readonly JsonSerializerOptions SerializerOptions =
        CreateSerializerOptions();
    private readonly string _path;
    private readonly IJournalFileProtector _fileProtector;
    private readonly IProtectedFileAccessValidator _accessValidator;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private bool _disposed;

    public AtomicDnsTransactionCheckpointStore(
        string path,
        IJournalFileProtector fileProtector,
        IProtectedFileAccessValidator accessValidator)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(fileProtector);
        ArgumentNullException.ThrowIfNull(accessValidator);
        if (!Path.IsPathFullyQualified(path))
        {
            throw new ArgumentException(
                "The DNS checkpoint path must be absolute.",
                nameof(path));
        }

        _path = Path.GetFullPath(path);
        _fileProtector = fileProtector;
        _accessValidator = accessValidator;
    }

    public async ValueTask<DnsTransactionCheckpoint?> LoadAsync(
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

    public async ValueTask PersistAsync(
        DnsTransactionCheckpoint checkpoint,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        EnsureValid(checkpoint);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var current = await LoadUnsafeAsync(cancellationToken).ConfigureAwait(false);
            if (current is not null
                && (current.TransactionId != checkpoint.TransactionId
                    || checkpoint.Revision <= current.Revision))
            {
                throw new DnsCheckpointStoreException(
                    "The DNS checkpoint update is stale or belongs to another transaction.");
            }

            await WriteUnsafeAsync(checkpoint, cancellationToken).ConfigureAwait(false);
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
                ?? throw new DnsCheckpointStoreException(
                    "The DNS checkpoint does not exist.");
            if (current.TransactionId != transactionId
                || current.Revision != expectedRevision
                || current.Phase != DnsTransactionPhase.Restored)
            {
                throw new DnsCheckpointStoreException(
                    "Only the matching, verified Restored DNS checkpoint may be deleted.");
            }

            File.Delete(_path);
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

    private async ValueTask<DnsTransactionCheckpoint?> LoadUnsafeAsync(
        CancellationToken cancellationToken)
    {
        if (!File.Exists(_path))
        {
            return null;
        }

        RejectReparsePoint(_path);
        _accessValidator.Validate(_path);
        var file = new FileInfo(_path);
        if (file.Length is <= 0 or > MaximumCheckpointBytes)
        {
            throw new DnsCheckpointStoreException(
                "The DNS checkpoint size is invalid.");
        }

        try
        {
            await using var stream = new FileStream(
                _path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                16 * 1024,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            var checkpoint = await JsonSerializer.DeserializeAsync<DnsTransactionCheckpoint>(
                stream,
                SerializerOptions,
                cancellationToken).ConfigureAwait(false)
                ?? throw new DnsCheckpointStoreException(
                    "The DNS checkpoint is empty.");
            EnsureValid(checkpoint);
            return checkpoint;
        }
        catch (JsonException exception)
        {
            throw new DnsCheckpointStoreException(
                "The DNS checkpoint is corrupt or contains unknown fields.",
                exception);
        }
    }

    private async ValueTask WriteUnsafeAsync(
        DnsTransactionCheckpoint checkpoint,
        CancellationToken cancellationToken)
    {
        var directory = Path.GetDirectoryName(_path)
            ?? throw new DnsCheckpointStoreException(
                "The DNS checkpoint directory is invalid.");
        Directory.CreateDirectory(directory);
        RejectReparsePoint(directory);
        var temporaryPath = Path.Combine(
            directory,
            $".{Path.GetFileName(_path)}.{Guid.NewGuid():N}.tmp");
        try
        {
            await using (var stream = new FileStream(
                temporaryPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                16 * 1024,
                FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await JsonSerializer.SerializeAsync(
                    stream,
                    checkpoint,
                    SerializerOptions,
                    cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }

            _fileProtector.Protect(temporaryPath);
            _accessValidator.Validate(temporaryPath);
            File.Move(temporaryPath, _path, overwrite: true);
        }
        catch (Exception exception) when (
            exception is IOException
                or UnauthorizedAccessException
                or JsonException
                or System.Security.SecurityException)
        {
            throw new DnsCheckpointStoreException(
                "The DNS checkpoint could not be persisted atomically.",
                exception);
        }
        finally
        {
            if (File.Exists(temporaryPath))
            {
                File.Delete(temporaryPath);
            }
        }
    }

    private static void EnsureValid(DnsTransactionCheckpoint checkpoint)
    {
        ArgumentNullException.ThrowIfNull(checkpoint);
        if (checkpoint.SchemaVersion != DnsTransactionCheckpoint.CurrentSchemaVersion
            || checkpoint.TransactionId == Guid.Empty
            || checkpoint.CreatedAt == default
            || checkpoint.UpdatedAt < checkpoint.CreatedAt
            || checkpoint.Interfaces.IsDefaultOrEmpty
            || checkpoint.Interfaces.Any(static item =>
                item.InterfaceGuid == Guid.Empty
                || item.Ipv4 is null
                || item.Ipv6 is null))
        {
            throw new DnsCheckpointStoreException(
                "The DNS checkpoint failed structural validation.");
        }
    }

    private static void RejectReparsePoint(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        {
            throw new DnsCheckpointStoreException(
                "DNS checkpoint paths cannot be reparse points.");
        }
    }

    private static JsonSerializerOptions CreateSerializerOptions()
    {
        var options = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            PropertyNameCaseInsensitive = false,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            WriteIndented = true,
            MaxDepth = 64,
        };
        options.Converters.Add(new JsonStringEnumConverter());
        return options;
    }
}
