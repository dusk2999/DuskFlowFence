using DuskFlowFence.Configuration;

namespace DuskFlowFence.App.Core;

public interface ISettingsRepository
{
    ValueTask<DuskFlowFenceSettings> LoadAsync(
        CancellationToken cancellationToken = default);

    ValueTask SaveAsync(
        DuskFlowFenceSettings settings,
        CancellationToken cancellationToken = default);
}

public sealed class AtomicSettingsRepository : ISettingsRepository, IAsyncDisposable
{
    private readonly AtomicSettingsStore _store;

    public AtomicSettingsRepository(string settingsPath)
    {
        _store = new AtomicSettingsStore(settingsPath);
    }

    public ValueTask<DuskFlowFenceSettings> LoadAsync(
        CancellationToken cancellationToken = default) =>
        _store.LoadAsync(cancellationToken);

    public ValueTask SaveAsync(
        DuskFlowFenceSettings settings,
        CancellationToken cancellationToken = default) =>
        _store.SaveAsync(settings, cancellationToken);

    public ValueTask DisposeAsync() => _store.DisposeAsync();
}

public sealed record SettingsSaveResult(
    bool Saved,
    IReadOnlyList<SettingsValidationIssue> Issues)
{
    public static SettingsSaveResult Success { get; } = new(true, []);
}

public sealed class SettingsWorkflow
{
    private readonly ISettingsRepository _repository;

    public SettingsWorkflow(ISettingsRepository repository)
    {
        _repository = repository ?? throw new ArgumentNullException(nameof(repository));
    }

    public ValueTask<DuskFlowFenceSettings> LoadAsync(
        CancellationToken cancellationToken = default) =>
        _repository.LoadAsync(cancellationToken);

    public async ValueTask<SettingsSaveResult> ValidateAndSaveAsync(
        DuskFlowFenceSettings settings,
        bool requireProtectionReady,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var validation = SettingsValidator.Validate(settings, requireProtectionReady);
        if (!validation.IsValid)
        {
            return new SettingsSaveResult(false, validation.Issues);
        }

        await _repository.SaveAsync(settings, cancellationToken).ConfigureAwait(false);
        return SettingsSaveResult.Success;
    }
}

public static class DohPresets
{
    public static IReadOnlyList<DohProfile> All { get; } =
    [
        new()
        {
            DisplayName = "Cloudflare",
            Endpoint = "https://cloudflare-dns.com/dns-query",
            TlsHostName = "cloudflare-dns.com",
            BootstrapAddresses = ["1.1.1.1", "1.0.0.1"],
        },
        new()
        {
            DisplayName = "Google Public DNS",
            Endpoint = "https://dns.google/dns-query",
            TlsHostName = "dns.google",
            BootstrapAddresses = ["8.8.8.8", "8.8.4.4"],
        },
        new()
        {
            DisplayName = "Quad9",
            Endpoint = "https://dns.quad9.net/dns-query",
            TlsHostName = "dns.quad9.net",
            BootstrapAddresses = ["9.9.9.9", "149.112.112.112"],
        },
    ];
}
