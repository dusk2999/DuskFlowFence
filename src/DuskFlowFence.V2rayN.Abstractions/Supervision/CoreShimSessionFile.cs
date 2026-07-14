using System.Text.Json.Serialization;

namespace DuskFlowFence.V2rayN.Abstractions.Supervision;

public static class CoreShimSessionFile
{
    public const int SchemaVersion = 1;
    public const string FileSuffix = ".duskflowfence-session.json";

    public static string GetPath(string shimExecutablePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(shimExecutablePath);
        if (!Path.IsPathFullyQualified(shimExecutablePath))
        {
            throw new CoreSupervisionException(
                "invalid_shim_path",
                "The CoreShim executable path is not absolute.");
        }

        return Path.GetFullPath(shimExecutablePath) + FileSuffix;
    }
}

public sealed record CoreShimSessionFileDocument
{
    [JsonRequired]
    public int SchemaVersion { get; init; }

    [JsonRequired]
    public string PipeName { get; init; } = string.Empty;

    [JsonRequired]
    public string SessionKey { get; init; } = string.Empty;

    [JsonRequired]
    public long Generation { get; init; }

    [JsonRequired]
    public string V2rayNVersion { get; init; } = string.Empty;

    [JsonRequired]
    public SupervisedCoreKind CoreKind { get; init; }

    public static CoreShimSessionFileDocument FromSettings(
        CoreShimSessionSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return new CoreShimSessionFileDocument
        {
            SchemaVersion = CoreShimSessionFile.SchemaVersion,
            PipeName = settings.PipeName,
            SessionKey = Convert.ToBase64String(settings.SessionKey),
            Generation = settings.Generation,
            V2rayNVersion = settings.V2rayNVersion,
            CoreKind = settings.CoreKind,
        };
    }

    public override string ToString()
    {
        return $"CoreShimSessionFileDocument {{ SchemaVersion = {SchemaVersion}, PipeName = [REDACTED], SessionKey = [REDACTED], Generation = {Generation}, V2rayNVersion = {V2rayNVersion}, CoreKind = {CoreKind} }}";
    }
}
