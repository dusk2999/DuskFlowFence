using System.Security.Cryptography;

namespace DuskFlowFence.V2rayN.Abstractions.Supervision;

public enum SupervisedCoreKind
{
    Xray,
    SingBox,
}

public static class CoreSupervisionProtocol
{
    public const int Version = 1;
    public const string SupportedV2rayNVersion = "7.23.4";
    public const int MinimumSessionKeyBytes = 32;
}

public static class CoreShimEnvironmentVariables
{
    public const string PipeName = "DUSKFLOWFENCE_CORE_PIPE";
    public const string SessionKey = "DUSKFLOWFENCE_CORE_SESSION_KEY";
    public const string Generation = "DUSKFLOWFENCE_CORE_GENERATION";
    public const string V2rayNVersion = "DUSKFLOWFENCE_V2RAYN_VERSION";
    public const string CoreKind = "DUSKFLOWFENCE_CORE_KIND";

    public static IReadOnlyList<string> All { get; } =
    [
        PipeName,
        SessionKey,
        Generation,
        V2rayNVersion,
        CoreKind,
    ];
}

public sealed class CoreShimSessionSettings : IDisposable
{
    private const string PipePrefix = "DuskFlowFence.Core.";

    public CoreShimSessionSettings(
        string pipeName,
        byte[] sessionKey,
        long generation,
        string v2rayNVersion,
        SupervisedCoreKind coreKind)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);
        ArgumentNullException.ThrowIfNull(sessionKey);

        if (!IsValidPipeName(pipeName))
        {
            throw new CoreSupervisionException("invalid_pipe_name", "The supervision pipe name is invalid.");
        }

        if (sessionKey.Length < CoreSupervisionProtocol.MinimumSessionKeyBytes)
        {
            throw new CoreSupervisionException("invalid_session_key", "The supervision session key is too short.");
        }

        if (generation <= 0)
        {
            throw new CoreSupervisionException("invalid_generation", "The policy generation must be positive.");
        }

        V2rayN7234Compatibility.RequireCanonicalVersion(v2rayNVersion);

        PipeName = pipeName;
        SessionKey = (byte[])sessionKey.Clone();
        Generation = generation;
        V2rayNVersion = v2rayNVersion;
        CoreKind = coreKind;
    }

    public string PipeName { get; }

    public byte[] SessionKey { get; }

    public long Generation { get; }

    public string V2rayNVersion { get; }

    public SupervisedCoreKind CoreKind { get; }

    public static CoreShimSessionSettings CreateFresh(long generation, SupervisedCoreKind coreKind)
    {
        var pipeName = PipePrefix + Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        return new CoreShimSessionSettings(
            pipeName,
            RandomNumberGenerator.GetBytes(CoreSupervisionProtocol.MinimumSessionKeyBytes),
            generation,
            CoreSupervisionProtocol.SupportedV2rayNVersion,
            coreKind);
    }

    public static CoreShimSessionSettings FromEnvironment(Func<string, string?> readVariable)
    {
        ArgumentNullException.ThrowIfNull(readVariable);

        var pipeName = RequireVariable(readVariable, CoreShimEnvironmentVariables.PipeName);
        var encodedKey = RequireVariable(readVariable, CoreShimEnvironmentVariables.SessionKey);
        var generationText = RequireVariable(readVariable, CoreShimEnvironmentVariables.Generation);
        var version = RequireVariable(readVariable, CoreShimEnvironmentVariables.V2rayNVersion);
        var kindText = RequireVariable(readVariable, CoreShimEnvironmentVariables.CoreKind);

        byte[] sessionKey;
        try
        {
            sessionKey = Convert.FromBase64String(encodedKey);
        }
        catch (FormatException exception)
        {
            throw new CoreSupervisionException(
                "invalid_session_key",
                "The supervision session key is not valid base64.",
                exception);
        }

        if (!long.TryParse(generationText, System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out var generation))
        {
            throw new CoreSupervisionException("invalid_generation", "The policy generation is invalid.");
        }

        if (!Enum.TryParse<SupervisedCoreKind>(kindText, ignoreCase: false, out var kind))
        {
            throw new CoreSupervisionException("invalid_core_kind", "The supervised core kind is invalid.");
        }

        return new CoreShimSessionSettings(pipeName, sessionKey, generation, version, kind);
    }

    public IReadOnlyDictionary<string, string> ToEnvironmentVariables()
    {
        return new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [CoreShimEnvironmentVariables.PipeName] = PipeName,
            [CoreShimEnvironmentVariables.SessionKey] = Convert.ToBase64String(SessionKey),
            [CoreShimEnvironmentVariables.Generation] = Generation.ToString(System.Globalization.CultureInfo.InvariantCulture),
            [CoreShimEnvironmentVariables.V2rayNVersion] = V2rayNVersion,
            [CoreShimEnvironmentVariables.CoreKind] = CoreKind.ToString(),
        };
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(SessionKey);
        GC.SuppressFinalize(this);
    }

    private static string RequireVariable(Func<string, string?> readVariable, string name)
    {
        var value = readVariable(name);
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new CoreSupervisionException("missing_environment", $"Required environment variable {name} is missing.");
        }

        return value;
    }

    private static bool IsValidPipeName(string value)
    {
        if (!value.StartsWith(PipePrefix, StringComparison.Ordinal) || value.Length is < 36 or > 160)
        {
            return false;
        }

        foreach (var character in value.AsSpan(PipePrefix.Length))
        {
            if (!(char.IsAsciiLetterOrDigit(character) || character is '-' or '_'))
            {
                return false;
            }
        }

        return true;
    }
}

public sealed class CoreSupervisionException : Exception
{
    public CoreSupervisionException(string errorCode, string message)
        : base(message)
    {
        ErrorCode = errorCode;
    }

    public CoreSupervisionException(string errorCode, string message, Exception innerException)
        : base(message, innerException)
    {
        ErrorCode = errorCode;
    }

    public string ErrorCode { get; }
}

public static class V2rayN7234Compatibility
{
    public static void RequireCanonicalVersion(string version)
    {
        if (!string.Equals(version, CoreSupervisionProtocol.SupportedV2rayNVersion, StringComparison.Ordinal))
        {
            throw new CoreSupervisionException(
                "unsupported_v2rayn_version",
                $"Only v2rayN {CoreSupervisionProtocol.SupportedV2rayNVersion} is supported by this bridge.");
        }
    }

    public static bool IsSupportedFileVersion(string? version)
    {
        if (string.IsNullOrWhiteSpace(version) || !Version.TryParse(version, out var parsed))
        {
            return false;
        }

        return parsed.Major == 7
            && parsed.Minor == 23
            && parsed.Build == 4
            && parsed.Revision is -1 or 0;
    }
}
