using System.Collections.Immutable;
using System.Globalization;

namespace DuskFlowFence.V2rayN.Abstractions;

public enum V2rayNCoreType
{
    Unknown = 0,
    Xray = 1,
    SingBox = 2,
}

public enum ConfigurationDiagnosticSeverity
{
    Information = 0,
    Warning = 1,
    Error = 2,
}

public static class V2rayNDiagnosticCodes
{
    public const string InvalidRequest = "V2N_INVALID_REQUEST";
    public const string InvalidJson = "V2N_INVALID_JSON";
    public const string DuplicateJsonProperty = "V2N_DUPLICATE_JSON_PROPERTY";
    public const string UnsupportedVersion = "V2N_UNSUPPORTED_VERSION";
    public const string UnknownConfiguration = "V2N_UNKNOWN_CONFIGURATION";
    public const string AmbiguousConfiguration = "V2N_AMBIGUOUS_CONFIGURATION";
    public const string CoreTypeMismatch = "V2N_CORE_TYPE_MISMATCH";
    public const string UnsupportedTopology = "V2N_UNSUPPORTED_TOPOLOGY";
    public const string ValidationFailed = "V2N_VALIDATION_FAILED";
    public const string ConfigurationPatched = "V2N_CONFIGURATION_PATCHED";
}

public sealed record ConfigurationDiagnostic(
    string Code,
    ConfigurationDiagnosticSeverity Severity,
    string Message,
    string? JsonPath = null);

public readonly record struct V2rayNFileVersion(
    int Major,
    int Minor,
    int Patch,
    int Revision = 0)
{
    public static bool TryParse(string? value, out V2rayNFileVersion version)
    {
        version = default;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var parts = value.Split('.', StringSplitOptions.TrimEntries);
        if (parts.Length is not (3 or 4))
        {
            return false;
        }

        Span<int> numbers = stackalloc int[4];
        for (var index = 0; index < parts.Length; index++)
        {
            if (!int.TryParse(
                    parts[index],
                    NumberStyles.None,
                    CultureInfo.InvariantCulture,
                    out numbers[index])
                || numbers[index] < 0)
            {
                return false;
            }
        }

        version = new V2rayNFileVersion(
            numbers[0],
            numbers[1],
            numbers[2],
            parts.Length == 4 ? numbers[3] : 0);
        return true;
    }

    public override string ToString() => Revision == 0
        ? $"{Major}.{Minor}.{Patch}"
        : $"{Major}.{Minor}.{Patch}.{Revision}";
}

public sealed record SupportedV2rayNVersion(
    V2rayNFileVersion FileVersion,
    string SchemaId,
    ImmutableArray<V2rayNCoreType> SupportedCoreTypes);

public sealed record Socks5RelayEndpoint(
    string Address,
    int Port,
    string Username,
    string Password)
{
    public override string ToString() =>
        $"{nameof(Socks5RelayEndpoint)} {{ Address = {Address}, Port = {Port}, Credentials = <redacted> }}";
}

public sealed record DnsBrokerEndpoint(string Address, int Port);

public sealed record V2rayNConfigPatchRequest(
    string FileVersion,
    V2rayNCoreType ExpectedCoreType,
    string SourceJson,
    string MobileInterfaceName,
    Socks5RelayEndpoint DirectRelay,
    DnsBrokerEndpoint DnsBroker)
{
    public override string ToString() =>
        $"{nameof(V2rayNConfigPatchRequest)} {{ FileVersion = {FileVersion}, ExpectedCoreType = {ExpectedCoreType}, SourceJson = <redacted>, MobileInterfaceName = {MobileInterfaceName}, DirectRelay = {DirectRelay}, DnsBroker = {DnsBroker} }}";
}

public sealed record ConfigurationTopology(
    string TunInboundTag,
    string DirectOutboundTag,
    ImmutableArray<string> PhysicalProxyOutboundTags);

public sealed record V2rayNConfigPatchResult(
    bool Succeeded,
    V2rayNCoreType DetectedCoreType,
    string? PatchedJson,
    string? OriginalSha256,
    string? PatchedSha256,
    string? SchemaId,
    ConfigurationTopology? Topology,
    ImmutableArray<ConfigurationDiagnostic> Diagnostics)
{
    public bool HasErrors => Diagnostics.Any(
        diagnostic => diagnostic.Severity == ConfigurationDiagnosticSeverity.Error);

    public override string ToString() =>
        $"{nameof(V2rayNConfigPatchResult)} {{ Succeeded = {Succeeded}, DetectedCoreType = {DetectedCoreType}, PatchedJson = <redacted>, OriginalSha256 = {OriginalSha256}, PatchedSha256 = {PatchedSha256}, SchemaId = {SchemaId}, DiagnosticCount = {Diagnostics.Length} }}";
}

public sealed record ConfigurationDetectionResult(
    bool Succeeded,
    V2rayNCoreType CoreType,
    ImmutableArray<ConfigurationDiagnostic> Diagnostics);
