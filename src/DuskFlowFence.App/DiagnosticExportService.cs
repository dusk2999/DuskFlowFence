using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using DuskFlowFence.Configuration;
using DuskFlowFence.Ipc;

namespace DuskFlowFence.App;

internal static class DiagnosticExportService
{
    private static readonly string[] ContentEntries =
        ["settings-summary.json", "status-summary.json"];

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
    };

    public static void Export(
        string destinationPath,
        DuskFlowFenceSettings settings,
        StatusSnapshot? status)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPath);
        ArgumentNullException.ThrowIfNull(settings);
        using var archive = ZipFile.Open(destinationPath, ZipArchiveMode.Create);
        WriteJson(archive, "manifest.json", new
        {
            product = "DuskFlowFence",
            exportedAt = DateTimeOffset.UtcNow,
            contents = ContentEntries,
            note = "本包不含访问域名、节点密钥、订阅令牌、代理链接或服务日志。",
        });
        WriteJson(archive, "settings-summary.json", new
        {
            settings.SchemaVersion,
            campusSsidCount = settings.CampusSsids.Length,
            campusInternalDomainCount = settings.CampusInternalDomains.Length,
            campusIpv4CidrCount = settings.CampusIpv4Cidrs.Length,
            dohConfigured = settings.ExternalDoh is not null,
            settings.PromptCooldownSeconds,
            v2rayNPathConfigured = !string.IsNullOrWhiteSpace(settings.V2rayNPath),
            settings.StartWithWindows,
            settings.CheckForUpdates,
            settings.NormalLoggingEnabled,
            effectiveDiagnosticLevel = settings.GetEffectiveDiagnosticLogLevel(
                DateTimeOffset.UtcNow),
            rememberedNetworkCount = settings.RememberedNetworks.Length,
            settings.FirstRunCompleted,
        });
        WriteJson(archive, "status-summary.json", status is null
            ? new { available = false }
            : new
            {
                available = true,
                status.Sequence,
                status.Generation,
                status.CreatedAt,
                status.State,
                status.PrimaryReason,
                status.V2rayNStatus,
                status.V2rayNVersion,
                status.V2rayNCoreKind,
                status.TunEnabled,
                status.NodeHealth,
                status.CampusInternalHealth,
                status.CampusPublicHealth,
                status.MobilePublicHealth,
                status.DnsMode,
                status.Ipv6Egress,
                status.IsHighRisk,
                status.RecoveryRequired,
                status.ConflictCode,
                status.SettingsRevision,
                status.SettingsValidationCodes,
                leakSelfTestState = status.LeakSelfTest.State,
                leakChecks = status.LeakSelfTest.Checks.Select(check => new
                {
                    check.Kind,
                    check.State,
                    check.ReasonCode,
                }),
                interfaces = status.Interfaces.Select((item, index) => new
                {
                    id = $"interface-{index + 1}",
                    item.Role,
                    item.LinkHealth,
                    item.CampusPresence,
                    item.PublicHealth,
                    item.IsSelected,
                    item.IsRemembered,
                }),
            });
    }

    private static void WriteJson(
        ZipArchive archive,
        string entryName,
        object value)
    {
        var json = JsonSerializer.Serialize(value, JsonOptions);
        EnsureRedacted(json);
        var entry = archive.CreateEntry(entryName, CompressionLevel.Optimal);
        using var stream = entry.Open();
        using var writer = new StreamWriter(stream, new UTF8Encoding(false));
        writer.Write(json);
    }

    private static void EnsureRedacted(string content)
    {
        string[] prohibited =
        [
            "vless://",
            "vmess://",
            "trojan://",
            "subscriptionToken",
            "privateKey",
            "password",
        ];
        if (prohibited.Any(value => content.Contains(
            value,
            StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException("诊断摘要脱敏检查未通过。");
        }
    }
}
