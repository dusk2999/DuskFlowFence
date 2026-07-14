using System.Text.Json;
using System.Text.Json.Serialization;
using DuskFlowFence.Recovery;

namespace DuskFlowFence.Recovery.Windows;

public enum ServiceBootstrapRecoveryState
{
    Clean = 1,
}

public sealed record ServiceReadinessMarker(
    int SchemaVersion,
    Guid InstanceId,
    int ProcessId,
    DateTimeOffset ProcessStartedAtUtc,
    DateTimeOffset PublishedAtUtc,
    string ServiceVersion,
    ServiceBootstrapRecoveryState BootstrapRecovery,
    bool IpcFirstInstanceOwned)
{
    public const int CurrentSchemaVersion = 1;
}

/// <summary>
/// Stores the service readiness attestation in the protected service-state
/// directory. The marker is evidence only while its PID, process start time,
/// freshness and ACL also match the running SCM service.
/// </summary>
public sealed class AtomicServiceReadinessMarkerStore
{
    private const long MaximumMarkerBytes = 16 * 1024;
    private static readonly JsonSerializerOptions SerializerOptions =
        CreateSerializerOptions();
    private readonly string _path;
    private readonly IJournalFileProtector _fileProtector;
    private readonly IProtectedFileAccessValidator _accessValidator;
    private readonly object _gate = new();

    public AtomicServiceReadinessMarkerStore(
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
                "The service readiness marker path must be absolute.",
                nameof(path));
        }

        _path = Path.GetFullPath(path);
        _fileProtector = fileProtector;
        _accessValidator = accessValidator;
    }

    public void Publish(ServiceReadinessMarker marker)
    {
        Validate(marker);
        lock (_gate)
        {
            var directory = Path.GetDirectoryName(_path)
                ?? throw new InvalidDataException(
                    "The service readiness marker directory is invalid.");
            Directory.CreateDirectory(directory);
            RejectReparse(directory);
            var temporaryPath = Path.Combine(
                directory,
                $".{Path.GetFileName(_path)}.{Guid.NewGuid():N}.tmp");
            try
            {
                using (var stream = new FileStream(
                    temporaryPath,
                    FileMode.CreateNew,
                    FileAccess.Write,
                    FileShare.None,
                    4096,
                    FileOptions.WriteThrough))
                {
                    JsonSerializer.Serialize(stream, marker, SerializerOptions);
                    stream.Flush(flushToDisk: true);
                }

                _fileProtector.Protect(temporaryPath);
                _accessValidator.Validate(temporaryPath);
                File.Move(temporaryPath, _path, overwrite: true);
                _accessValidator.Validate(_path);
            }
            finally
            {
                if (File.Exists(temporaryPath))
                {
                    File.Delete(temporaryPath);
                }
            }
        }
    }

    public ServiceReadinessMarker? Read()
    {
        lock (_gate)
        {
            if (!File.Exists(_path))
            {
                return null;
            }

            RejectReparse(_path);
            _accessValidator.Validate(_path);
            var file = new FileInfo(_path);
            if (file.Length is <= 0 or > MaximumMarkerBytes)
            {
                throw new InvalidDataException(
                    "The service readiness marker size is invalid.");
            }

            try
            {
                using var stream = new FileStream(
                    _path,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.Read,
                    4096,
                    FileOptions.SequentialScan);
                var marker = JsonSerializer.Deserialize<ServiceReadinessMarker>(
                    stream,
                    SerializerOptions)
                    ?? throw new InvalidDataException(
                        "The service readiness marker is empty.");
                Validate(marker);
                return marker;
            }
            catch (JsonException exception)
            {
                throw new InvalidDataException(
                    "The service readiness marker is corrupt or contains unknown fields.",
                    exception);
            }
        }
    }

    public void Delete(Guid? expectedInstanceId = null)
    {
        lock (_gate)
        {
            if (!File.Exists(_path))
            {
                return;
            }

            RejectReparse(_path);

            if (expectedInstanceId is not null)
            {
                var current = Read();
                if (current?.InstanceId != expectedInstanceId.Value)
                {
                    throw new InvalidOperationException(
                        "The readiness marker belongs to another service instance.");
                }
            }

            File.Delete(_path);
        }
    }

    private static void Validate(ServiceReadinessMarker marker)
    {
        ArgumentNullException.ThrowIfNull(marker);
        if (marker.SchemaVersion != ServiceReadinessMarker.CurrentSchemaVersion
            || marker.InstanceId == Guid.Empty
            || marker.ProcessId <= 0
            || marker.ProcessStartedAtUtc == default
            || marker.PublishedAtUtc < marker.ProcessStartedAtUtc
            || string.IsNullOrWhiteSpace(marker.ServiceVersion)
            || marker.ServiceVersion.Length > 128
            || marker.BootstrapRecovery != ServiceBootstrapRecoveryState.Clean
            || !marker.IpcFirstInstanceOwned)
        {
            throw new InvalidDataException(
                "The service readiness marker failed structural validation.");
        }
    }

    private static void RejectReparse(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        {
            throw new InvalidDataException(
                "Service readiness paths cannot be reparse points.");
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
            MaxDepth = 16,
        };
        options.Converters.Add(new JsonStringEnumConverter());
        return options;
    }
}
