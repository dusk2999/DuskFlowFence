using System.Text.Json;
using System.Text.Json.Serialization;

namespace DuskFlowFence.Configuration;

public sealed class SettingsStoreException : Exception
{
    public SettingsStoreException(string message)
        : base(message)
    {
    }

    public SettingsStoreException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

public sealed class AtomicSettingsStore : IAsyncDisposable
{
    private const int MaximumSettingsBytes = 1024 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = CreateJsonOptions();
    private readonly string _path;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private bool _disposed;

    public AtomicSettingsStore(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (!Path.IsPathFullyQualified(path))
        {
            throw new ArgumentException("The settings path must be absolute.", nameof(path));
        }

        _path = Path.GetFullPath(path);
    }

    public async ValueTask<DuskFlowFenceSettings> LoadAsync(
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!File.Exists(_path))
            {
                return new DuskFlowFenceSettings();
            }

            RejectReparsePoint(_path);
            var file = new FileInfo(_path);
            if (file.Length is <= 0 or > MaximumSettingsBytes)
            {
                throw new SettingsStoreException("The settings file size is invalid.");
            }

            await using var stream = new FileStream(
                _path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                4096,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            try
            {
                return await JsonSerializer.DeserializeAsync<DuskFlowFenceSettings>(
                    stream,
                    JsonOptions,
                    cancellationToken).ConfigureAwait(false)
                    ?? throw new SettingsStoreException("The settings file is empty.");
            }
            catch (JsonException exception)
            {
                throw new SettingsStoreException("The settings file is invalid.", exception);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask SaveAsync(
        DuskFlowFenceSettings settings,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(settings);
        var validation = SettingsValidator.Validate(settings, requireProtectionReady: false);
        if (!validation.IsValid)
        {
            throw new SettingsStoreException(
                "The settings object failed validation: "
                + string.Join(',', validation.Issues.Select(issue => issue.Code)));
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var directory = Path.GetDirectoryName(_path)
                ?? throw new SettingsStoreException("The settings directory is invalid.");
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
                    4096,
                    FileOptions.Asynchronous | FileOptions.WriteThrough))
                {
                    await JsonSerializer.SerializeAsync(
                        stream,
                        settings,
                        JsonOptions,
                        cancellationToken).ConfigureAwait(false);
                    await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                    stream.Flush(flushToDisk: true);
                }

                if (File.Exists(_path))
                {
                    RejectReparsePoint(_path);
                    File.Move(temporaryPath, _path, overwrite: true);
                }
                else
                {
                    File.Move(temporaryPath, _path, overwrite: false);
                }
            }
            finally
            {
                if (File.Exists(temporaryPath))
                {
                    File.Delete(temporaryPath);
                }
            }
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

    private static void RejectReparsePoint(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        {
            throw new SettingsStoreException(
                "Settings paths cannot be symbolic links or reparse points.");
        }
    }

    private static JsonSerializerOptions CreateJsonOptions()
    {
        var options = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            PropertyNameCaseInsensitive = false,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            WriteIndented = true,
        };
        options.Converters.Add(new JsonStringEnumConverter());
        return options;
    }
}
