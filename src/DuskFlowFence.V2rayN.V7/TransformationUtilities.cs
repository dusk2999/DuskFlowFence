using System.Collections.Immutable;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DuskFlowFence.V2rayN.Abstractions;

namespace DuskFlowFence.V2rayN.V7;

internal static class TransformationUtilities
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
    };

    public static string Serialize(JsonObject root) => root.ToJsonString(SerializerOptions);

    public static string Sha256(string value) => Convert.ToHexString(
        SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    public static bool IsValidLoopback(string? address) =>
        IPAddress.TryParse(address, out var parsedAddress) && IPAddress.IsLoopback(parsedAddress);

    public static bool IsLoopbackHost(string? address)
    {
        if (address is null)
        {
            return false;
        }

        return address.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || IsValidLoopback(address);
    }

    public static bool IsValidPort(int port) => port is > 0 and <= ushort.MaxValue;

    public static bool HasControlCharacters(string value) => value.Any(char.IsControl);

    public static string? GetString(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue<string>(out var text)
            ? text
            : null;

    public static bool IsNonEmptyArray(JsonNode? node) => node is JsonArray { Count: > 0 };

    public static ConfigurationDiagnostic Error(string code, string message, string? path = null) =>
        new(code, ConfigurationDiagnosticSeverity.Error, message, path);

    public static V2rayNConfigPatchResult Failure(
        V2rayNCoreType coreType,
        string? originalHash,
        IEnumerable<ConfigurationDiagnostic> diagnostics) =>
        new(
            false,
            coreType,
            null,
            originalHash,
            null,
            null,
            null,
            diagnostics.ToImmutableArray());

    public static bool ContainsNonEmptyProperty(JsonNode? node, string propertyName)
    {
        if (node is JsonObject obj)
        {
            foreach (var (name, child) in obj)
            {
                if (name.Equals(propertyName, StringComparison.Ordinal)
                    && child is not null
                    && (child is not JsonValue value
                        || !value.TryGetValue<string>(out var text)
                        || !string.IsNullOrWhiteSpace(text)))
                {
                    return true;
                }

                if (ContainsNonEmptyProperty(child, propertyName))
                {
                    return true;
                }
            }
        }
        else if (node is JsonArray array)
        {
            foreach (var child in array)
            {
                if (ContainsNonEmptyProperty(child, propertyName))
                {
                    return true;
                }
            }
        }

        return false;
    }
}
