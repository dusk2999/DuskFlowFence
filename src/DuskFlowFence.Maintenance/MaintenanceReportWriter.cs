using System.Text.Json;
using System.Text.Json.Serialization;

namespace DuskFlowFence.Maintenance;

internal static class MaintenanceReportWriter
{
    private static readonly JsonSerializerOptions JsonOptions = CreateJsonOptions();

    internal static async ValueTask WriteAsync(
        MaintenanceReport report,
        MaintenanceOutputFormat format,
        TextWriter writer)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(writer);
        if (format == MaintenanceOutputFormat.Json)
        {
            await writer.WriteLineAsync(JsonSerializer.Serialize(report, JsonOptions))
                .ConfigureAwait(false);
            return;
        }

        await writer.WriteLineAsync($"操作：{report.Operation}").ConfigureAwait(false);
        await writer.WriteLineAsync(
            $"服务：{report.Service.State}（{report.Service.Detail}）")
            .ConfigureAwait(false);
        await writer.WriteLineAsync(
            $"DNS checkpoint：{(report.DnsCheckpointPresent ? "存在" : "无")}")
            .ConfigureAwait(false);
        await writer.WriteLineAsync(
            $"恢复 journal：{(report.RecoveryJournalPresent ? "存在" : "无")}")
            .ConfigureAwait(false);
        await writer.WriteLineAsync($"结论：{(report.IsClean ? "干净" : "需要处理")}")
            .ConfigureAwait(false);
        foreach (var finding in report.Findings)
        {
            var path = finding.Path is null ? string.Empty : $" [{finding.Path}]";
            await writer.WriteLineAsync(
                $"- {finding.Severity}: {finding.Code} - {finding.Message}{path}")
                .ConfigureAwait(false);
        }
    }

    private static JsonSerializerOptions CreateJsonOptions()
    {
        var options = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            WriteIndented = true,
        };
        options.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.CamelCase));
        return options;
    }
}
