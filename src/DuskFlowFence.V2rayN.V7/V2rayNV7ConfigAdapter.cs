using System.Collections.Immutable;
using DuskFlowFence.V2rayN.Abstractions;

namespace DuskFlowFence.V2rayN.V7;

public sealed class V2rayNV7ConfigAdapter : IV2rayNConfigAdapter
{
    private readonly V2rayNV7VersionPolicy _versionPolicy;

    public V2rayNV7ConfigAdapter()
        : this(new V2rayNV7VersionPolicy())
    {
    }

    public V2rayNV7ConfigAdapter(V2rayNV7VersionPolicy versionPolicy)
    {
        ArgumentNullException.ThrowIfNull(versionPolicy);
        _versionPolicy = versionPolicy;
    }

    public IReadOnlyList<SupportedV2rayNVersion> SupportedVersions => _versionPolicy.SupportedVersions;

    public V2rayNConfigPatchResult Transform(V2rayNConfigPatchRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        var requestDiagnostics = ValidateRequest(request);
        if (requestDiagnostics.Length > 0)
        {
            return TransformationUtilities.Failure(
                V2rayNCoreType.Unknown,
                null,
                requestDiagnostics);
        }

        if (!JsonConfigurationParser.TryParse(
                request.SourceJson,
                out var parsedRoot,
                out var parseDiagnostics))
        {
            return TransformationUtilities.Failure(
                V2rayNCoreType.Unknown,
                null,
                parseDiagnostics);
        }

        var originalHash = TransformationUtilities.Sha256(request.SourceJson);

        var detection = V2rayNConfigurationDetector.Detect(parsedRoot!);
        if (!detection.Succeeded)
        {
            return TransformationUtilities.Failure(
                V2rayNCoreType.Unknown,
                originalHash,
                detection.Diagnostics);
        }

        if (request.ExpectedCoreType != V2rayNCoreType.Unknown
            && request.ExpectedCoreType != detection.CoreType)
        {
            return TransformationUtilities.Failure(
                detection.CoreType,
                originalHash,
                [TransformationUtilities.Error(
                    V2rayNDiagnosticCodes.CoreTypeMismatch,
                    $"The generated configuration is {detection.CoreType}, not the expected {request.ExpectedCoreType}.")]);
        }

        if (!_versionPolicy.TryResolve(
                request.FileVersion,
                detection.CoreType,
                out var supportedVersion))
        {
            return TransformationUtilities.Failure(
                detection.CoreType,
                originalHash,
                [TransformationUtilities.Error(
                    V2rayNDiagnosticCodes.UnsupportedVersion,
                    $"The v2rayN file version is not in the tested exact-version allowlist for {detection.CoreType}.")]);
        }

        var workingCopy = parsedRoot!.DeepClone().AsObject();
        return detection.CoreType switch
        {
            V2rayNCoreType.Xray => XrayConfigurationTransformer.Transform(
                workingCopy,
                request,
                originalHash!,
                supportedVersion!),
            V2rayNCoreType.SingBox => SingBoxConfigurationTransformer.Transform(
                workingCopy,
                request,
                originalHash!,
                supportedVersion!),
            _ => TransformationUtilities.Failure(
                detection.CoreType,
                originalHash,
                [TransformationUtilities.Error(
                    V2rayNDiagnosticCodes.UnknownConfiguration,
                    "The detected core type has no registered transformer.")]),
        };
    }

    private static ImmutableArray<ConfigurationDiagnostic> ValidateRequest(
        V2rayNConfigPatchRequest request)
    {
        var diagnostics = ImmutableArray.CreateBuilder<ConfigurationDiagnostic>();
        if (string.IsNullOrWhiteSpace(request.FileVersion)
            || request.FileVersion.Length > 32
            || TransformationUtilities.HasControlCharacters(request.FileVersion))
        {
            diagnostics.Add(Invalid("A valid v2rayN file version is required."));
        }

        if (string.IsNullOrWhiteSpace(request.SourceJson))
        {
            diagnostics.Add(Invalid("A generated core configuration is required."));
        }

        if (string.IsNullOrWhiteSpace(request.MobileInterfaceName)
            || request.MobileInterfaceName.Length > 256
            || TransformationUtilities.HasControlCharacters(request.MobileInterfaceName))
        {
            diagnostics.Add(Invalid("The mobile interface name is empty or invalid."));
        }

        if (request.DirectRelay is null
            || !TransformationUtilities.IsValidLoopback(request.DirectRelay.Address)
            || !TransformationUtilities.IsValidPort(request.DirectRelay.Port)
            || string.IsNullOrEmpty(request.DirectRelay.Username)
            || string.IsNullOrEmpty(request.DirectRelay.Password)
            || request.DirectRelay.Username.Length > byte.MaxValue
            || request.DirectRelay.Password.Length > byte.MaxValue)
        {
            diagnostics.Add(Invalid(
                "The Direct Relay must use an IP loopback endpoint, a valid port, and SOCKS5 credentials of at most 255 characters."));
        }

        if (request.DnsBroker is null
            || !TransformationUtilities.IsValidLoopback(request.DnsBroker.Address)
            || !TransformationUtilities.IsValidPort(request.DnsBroker.Port))
        {
            diagnostics.Add(Invalid("The DNS Broker must use an IP loopback endpoint and a valid port."));
        }

        if (request.DirectRelay is not null
            && request.DnsBroker is not null
            && request.DirectRelay.Port == request.DnsBroker.Port
            && request.DirectRelay.Address.Equals(
                request.DnsBroker.Address,
                StringComparison.OrdinalIgnoreCase))
        {
            diagnostics.Add(Invalid("The Direct Relay and DNS Broker endpoints must be distinct."));
        }

        return diagnostics.ToImmutable();
    }

    private static ConfigurationDiagnostic Invalid(string message) =>
        TransformationUtilities.Error(V2rayNDiagnosticCodes.InvalidRequest, message);
}
