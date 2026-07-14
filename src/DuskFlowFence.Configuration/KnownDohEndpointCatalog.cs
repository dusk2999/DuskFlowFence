namespace DuskFlowFence.Configuration;

/// <summary>
/// Conservative literal-address catalog for commonly used public encrypted-DNS
/// services. It supplements, rather than replaces, the selected resolver's
/// explicit bootstrap addresses and the user's additions.
/// </summary>
public static class KnownDohEndpointCatalog
{
    public static IReadOnlyList<string> Addresses { get; } = Array.AsReadOnly(
    [
        // Cloudflare
        "1.1.1.1",
        "1.0.0.1",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
        // Google Public DNS
        "8.8.8.8",
        "8.8.4.4",
        "2001:4860:4860::8888",
        "2001:4860:4860::8844",
        // Quad9
        "9.9.9.9",
        "149.112.112.112",
        "2620:fe::fe",
        "2620:fe::9",
        // AliDNS
        "223.5.5.5",
        "223.6.6.6",
        "2400:3200::1",
        "2400:3200:baba::1",
        // DNSPod Public DNS
        "1.12.12.12",
        "120.53.53.53",
        // AdGuard DNS
        "94.140.14.14",
        "94.140.15.15",
        "2a10:50c0::ad1:ff",
        "2a10:50c0::ad2:ff",
    ]);
}
