namespace DuskFlowFence.V2rayN.Abstractions;

public interface IV2rayNConfigurationDetector
{
    ConfigurationDetectionResult Detect(string sourceJson);
}

public interface IV2rayNConfigAdapter
{
    IReadOnlyList<SupportedV2rayNVersion> SupportedVersions { get; }

    V2rayNConfigPatchResult Transform(V2rayNConfigPatchRequest request);
}
