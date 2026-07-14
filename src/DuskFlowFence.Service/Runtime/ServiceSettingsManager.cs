using System.Security.Cryptography;
using System.Text;
using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;
using DuskFlowFence.Network.Abstractions;
using DuskFlowFence.Service.Observation;

namespace DuskFlowFence.Service.Runtime;

public sealed record SettingsSnapshot(
    long Revision,
    DuskFlowFenceSettings Settings,
    SettingsValidationResult Validation);

public sealed record SettingsSaveResult(
    bool Saved,
    bool RevisionConflict,
    SettingsSnapshot Snapshot);

public interface IServiceSettings
{
    SettingsSnapshot Current { get; }

    ValueTask InitializeAsync(CancellationToken cancellationToken = default);

    SettingsValidationResult Validate(
        DuskFlowFenceSettings settings,
        bool requireProtectionReady);

    ValueTask<SettingsSaveResult> SaveAsync(
        long expectedRevision,
        DuskFlowFenceSettings settings,
        CancellationToken cancellationToken = default);
}

public sealed class ServiceSettingsManager : IServiceSettings, IDisposable
{
    private readonly AtomicSettingsStore _store;
    private readonly TimeProvider _timeProvider;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private SettingsSnapshot _current = new(
        Revision: 0,
        new DuskFlowFenceSettings(),
        SettingsValidator.Validate(
            new DuskFlowFenceSettings(),
            requireProtectionReady: false));
    private bool _disposed;

    public ServiceSettingsManager(
        AtomicSettingsStore store,
        TimeProvider timeProvider)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
    }

    public SettingsSnapshot Current => Volatile.Read(ref _current);

    public async ValueTask InitializeAsync(
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_current.Revision != 0)
            {
                return;
            }

            var settings = await _store.LoadAsync(cancellationToken).ConfigureAwait(false);
            var validation = Validate(settings, requireProtectionReady: false);
            if (!validation.IsValid)
            {
                throw new SettingsStoreException(
                    "The persisted service settings failed strict validation.");
            }

            Volatile.Write(
                ref _current,
                new SettingsSnapshot(1, settings, validation));
        }
        finally
        {
            _gate.Release();
        }
    }

    public SettingsValidationResult Validate(
        DuskFlowFenceSettings settings,
        bool requireProtectionReady)
    {
        return SettingsValidator.Validate(
            settings,
            requireProtectionReady,
            _timeProvider);
    }

    public async ValueTask<SettingsSaveResult> SaveAsync(
        long expectedRevision,
        DuskFlowFenceSettings settings,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(settings);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var current = _current;
            if (expectedRevision != current.Revision)
            {
                return new SettingsSaveResult(
                    Saved: false,
                    RevisionConflict: true,
                    current);
            }

            var validation = Validate(settings, requireProtectionReady: false);
            if (!validation.IsValid)
            {
                return new SettingsSaveResult(
                    Saved: false,
                    RevisionConflict: false,
                    new SettingsSnapshot(current.Revision, settings, validation));
            }

            await _store.SaveAsync(settings, cancellationToken).ConfigureAwait(false);
            var updated = new SettingsSnapshot(
                checked(current.Revision + 1),
                settings,
                validation);
            Volatile.Write(ref _current, updated);
            return new SettingsSaveResult(
                Saved: true,
                RevisionConflict: false,
                updated);
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            _disposed = true;
            _gate.Dispose();
        }
    }
}

public sealed class SettingsNetworkMemoryLookup(IServiceSettings settings) :
    INetworkMemoryLookup
{
    private readonly IServiceSettings _settings = settings
        ?? throw new ArgumentNullException(nameof(settings));

    public NetworkMemoryMatch Match(NetworkInterfaceSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var fingerprintId = NetworkFingerprintIdentifier.Create(snapshot);
        var remembered = _settings.Current.Settings.RememberedNetworks
            .FirstOrDefault(item => string.Equals(
                item.FingerprintId,
                fingerprintId,
                StringComparison.OrdinalIgnoreCase));
        return remembered is null
            ? new NetworkMemoryMatch(
                RememberedInterfaceRole.None,
                MatchesCampusFingerprint: false,
                MatchesMobileFingerprint: false)
            : new NetworkMemoryMatch(
                remembered.Role,
                remembered.Role == RememberedInterfaceRole.Campus,
                remembered.Role == RememberedInterfaceRole.Mobile);
    }
}

public static class NetworkFingerprintIdentifier
{
    public static string Create(NetworkInterfaceSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var material = string.Join(
            '\n',
            snapshot.StableId,
            Convert.ToHexString(snapshot.PhysicalAddress.AsSpan()),
            snapshot.MediaKind,
            snapshot.Ssid ?? string.Empty,
            snapshot.GatewayAddresses
                .OrderBy(static address => address.AddressFamily)
                .ThenBy(static address => address.ToString(), StringComparer.Ordinal)
                .FirstOrDefault()?.ToString() ?? string.Empty);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(material)));
    }
}
