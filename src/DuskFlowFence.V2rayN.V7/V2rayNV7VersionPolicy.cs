using System.Collections.Immutable;
using DuskFlowFence.V2rayN.Abstractions;

namespace DuskFlowFence.V2rayN.V7;

public sealed class V2rayNV7VersionPolicy
{
    private static readonly ImmutableArray<SupportedV2rayNVersion> DefaultAllowlist =
    [
        new(
            new V2rayNFileVersion(7, 23, 4),
            "v2rayn-7.23.4-generated-config-v1",
            [V2rayNCoreType.Xray, V2rayNCoreType.SingBox]),
    ];

    private readonly ImmutableArray<SupportedV2rayNVersion> _allowlist = DefaultAllowlist;

    public IReadOnlyList<SupportedV2rayNVersion> SupportedVersions => _allowlist;

    public bool TryResolve(
        string? fileVersion,
        V2rayNCoreType coreType,
        out SupportedV2rayNVersion? supportedVersion)
    {
        supportedVersion = null;
        if (!V2rayNFileVersion.TryParse(fileVersion, out var parsedVersion))
        {
            return false;
        }

        supportedVersion = _allowlist.FirstOrDefault(candidate =>
            candidate.FileVersion == parsedVersion
            && candidate.SupportedCoreTypes.Contains(coreType));
        return supportedVersion is not null;
    }
}
