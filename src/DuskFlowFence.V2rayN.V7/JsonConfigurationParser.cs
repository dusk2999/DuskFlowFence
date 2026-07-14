using System.Collections.Immutable;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DuskFlowFence.V2rayN.Abstractions;

namespace DuskFlowFence.V2rayN.V7;

internal static class JsonConfigurationParser
{
    private const int MaximumConfigurationBytes = 8 * 1024 * 1024;

    private static readonly JsonDocumentOptions DocumentOptions = new()
    {
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = 128,
    };

    public static bool TryParse(
        string? sourceJson,
        out JsonObject? root,
        out ImmutableArray<ConfigurationDiagnostic> diagnostics)
    {
        root = null;
        var builder = ImmutableArray.CreateBuilder<ConfigurationDiagnostic>();
        if (string.IsNullOrWhiteSpace(sourceJson))
        {
            builder.Add(Error(
                V2rayNDiagnosticCodes.InvalidJson,
                "The generated core configuration is empty."));
            diagnostics = builder.ToImmutable();
            return false;
        }

        if (Encoding.UTF8.GetByteCount(sourceJson) > MaximumConfigurationBytes)
        {
            builder.Add(Error(
                V2rayNDiagnosticCodes.InvalidJson,
                "The generated core configuration exceeds the supported size limit."));
            diagnostics = builder.ToImmutable();
            return false;
        }

        try
        {
            using var document = JsonDocument.Parse(sourceJson, DocumentOptions);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                builder.Add(Error(
                    V2rayNDiagnosticCodes.InvalidJson,
                    "The generated core configuration root must be a JSON object.",
                    "$"));
                diagnostics = builder.ToImmutable();
                return false;
            }

            FindDuplicateProperties(document.RootElement, "$", builder);
            if (builder.Count > 0)
            {
                diagnostics = builder.ToImmutable();
                return false;
            }

            root = JsonNode.Parse(
                sourceJson,
                new JsonNodeOptions { PropertyNameCaseInsensitive = false },
                DocumentOptions) as JsonObject;
            if (root is null)
            {
                builder.Add(Error(
                    V2rayNDiagnosticCodes.InvalidJson,
                    "The generated core configuration could not be materialized.",
                    "$"));
                diagnostics = builder.ToImmutable();
                return false;
            }

            diagnostics = [];
            return true;
        }
        catch (JsonException exception)
        {
            builder.Add(Error(
                V2rayNDiagnosticCodes.InvalidJson,
                $"The generated core configuration is not valid JSON at line {exception.LineNumber}, byte {exception.BytePositionInLine}."));
            diagnostics = builder.ToImmutable();
            return false;
        }
    }

    private static void FindDuplicateProperties(
        JsonElement element,
        string path,
        ImmutableArray<ConfigurationDiagnostic>.Builder diagnostics)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                {
                    var names = new HashSet<string>(StringComparer.Ordinal);
                    foreach (var property in element.EnumerateObject())
                    {
                        var propertyPath = AppendProperty(path, property.Name);
                        if (!names.Add(property.Name))
                        {
                            diagnostics.Add(Error(
                                V2rayNDiagnosticCodes.DuplicateJsonProperty,
                                "Duplicate JSON properties are not accepted because their interpretation is ambiguous.",
                                propertyPath));
                        }

                        FindDuplicateProperties(property.Value, propertyPath, diagnostics);
                    }

                    break;
                }

            case JsonValueKind.Array:
                {
                    var index = 0;
                    foreach (var item in element.EnumerateArray())
                    {
                        FindDuplicateProperties(item, $"{path}[{index}]", diagnostics);
                        index++;
                    }

                    break;
                }
        }
    }

    private static string AppendProperty(string path, string propertyName) =>
        propertyName.All(character => char.IsLetterOrDigit(character) || character == '_')
            ? $"{path}.{propertyName}"
            : $"{path}['{propertyName.Replace("'", "\\'", StringComparison.Ordinal)}']";

    private static ConfigurationDiagnostic Error(string code, string message, string? path = null) =>
        new(code, ConfigurationDiagnosticSeverity.Error, message, path);
}
