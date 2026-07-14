using System.Collections.Immutable;
using System.Text.Json.Nodes;
using DuskFlowFence.V2rayN.Abstractions;

namespace DuskFlowFence.V2rayN.V7;

public sealed class V2rayNConfigurationDetector : IV2rayNConfigurationDetector
{
    public ConfigurationDetectionResult Detect(string sourceJson)
    {
        if (!JsonConfigurationParser.TryParse(sourceJson, out var root, out var diagnostics))
        {
            return new ConfigurationDetectionResult(false, V2rayNCoreType.Unknown, diagnostics);
        }

        return Detect(root!);
    }

    internal static ConfigurationDetectionResult Detect(JsonObject root)
    {
        var diagnostics = ImmutableArray.CreateBuilder<ConfigurationDiagnostic>();
        if (root["outbounds"] is not JsonArray outbounds || outbounds.Count == 0)
        {
            diagnostics.Add(Error(
                V2rayNDiagnosticCodes.UnknownConfiguration,
                "A supported generated configuration must contain a non-empty outbounds array.",
                "$.outbounds"));
            return Failure(diagnostics);
        }

        var protocolOutbounds = 0;
        var typedOutbounds = 0;
        for (var index = 0; index < outbounds.Count; index++)
        {
            if (outbounds[index] is not JsonObject outbound)
            {
                diagnostics.Add(Error(
                    V2rayNDiagnosticCodes.UnknownConfiguration,
                    "Every outbound must be a JSON object.",
                    $"$.outbounds[{index}]"));
                continue;
            }

            if (outbound["protocol"] is JsonValue)
            {
                protocolOutbounds++;
            }

            if (outbound["type"] is JsonValue)
            {
                typedOutbounds++;
            }
        }

        if (diagnostics.Count > 0)
        {
            return Failure(diagnostics);
        }

        var hasXrayRoute = root["routing"] is JsonObject;
        var hasSingBoxRoute = root["route"] is JsonObject;
        var isXray = protocolOutbounds == outbounds.Count && typedOutbounds == 0 && hasXrayRoute && !hasSingBoxRoute;
        var isSingBox = typedOutbounds == outbounds.Count && protocolOutbounds == 0 && hasSingBoxRoute && !hasXrayRoute;

        if (isXray)
        {
            return new ConfigurationDetectionResult(true, V2rayNCoreType.Xray, []);
        }

        if (isSingBox)
        {
            return new ConfigurationDetectionResult(true, V2rayNCoreType.SingBox, []);
        }

        var hasMixedSignals = protocolOutbounds > 0
            || typedOutbounds > 0
            || hasXrayRoute
            || hasSingBoxRoute;
        diagnostics.Add(Error(
            hasMixedSignals
                ? V2rayNDiagnosticCodes.AmbiguousConfiguration
                : V2rayNDiagnosticCodes.UnknownConfiguration,
            hasMixedSignals
                ? "The generated configuration mixes or omits required Xray and sing-box schema markers."
                : "The generated configuration does not match a supported Xray or sing-box schema.",
            "$"));
        return Failure(diagnostics);
    }

    private static ConfigurationDetectionResult Failure(
        ImmutableArray<ConfigurationDiagnostic>.Builder diagnostics) =>
        new(false, V2rayNCoreType.Unknown, diagnostics.ToImmutable());

    private static ConfigurationDiagnostic Error(string code, string message, string? path = null) =>
        new(code, ConfigurationDiagnosticSeverity.Error, message, path);
}
