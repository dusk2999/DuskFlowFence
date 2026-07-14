namespace DuskFlowFence.V2rayN.Abstractions.Supervision;

public sealed class V2rayN7234CoreCommand
{
    private readonly string[] _originalArguments;

    private V2rayN7234CoreCommand(
        SupervisedCoreKind coreKind,
        string sourceConfigPath,
        string[] originalArguments)
    {
        CoreKind = coreKind;
        SourceConfigPath = sourceConfigPath;
        _originalArguments = originalArguments;
    }

    public SupervisedCoreKind CoreKind { get; }

    public string SourceConfigPath { get; }

    public IReadOnlyList<string> OriginalArguments => _originalArguments;

    public static V2rayN7234CoreCommand Parse(
        SupervisedCoreKind coreKind,
        IReadOnlyList<string> arguments,
        string workingDirectory)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        ArgumentException.ThrowIfNullOrWhiteSpace(workingDirectory);

        var expectedCount = coreKind == SupervisedCoreKind.Xray ? 3 : 4;
        var valid = arguments.Count == expectedCount
            && string.Equals(arguments[0], "run", StringComparison.Ordinal)
            && string.Equals(arguments[1], "-c", StringComparison.Ordinal)
            && !string.IsNullOrWhiteSpace(arguments[2]);

        if (coreKind == SupervisedCoreKind.SingBox)
        {
            valid = valid && string.Equals(arguments[3], "--disable-color", StringComparison.Ordinal);
        }

        if (!valid)
        {
            throw new CoreSupervisionException(
                "unsupported_core_arguments",
                $"The {coreKind} arguments do not match the v2rayN 7.23.4 supervised launch contract.");
        }

        var sourcePath = Path.GetFullPath(arguments[2], workingDirectory);
        if (!Path.IsPathFullyQualified(sourcePath) || !string.Equals(Path.GetExtension(sourcePath), ".json", StringComparison.OrdinalIgnoreCase))
        {
            throw new CoreSupervisionException("invalid_config_path", "The generated core configuration path is invalid.");
        }

        return new V2rayN7234CoreCommand(coreKind, sourcePath, arguments.ToArray());
    }

    public IReadOnlyList<string> BuildValidationArguments(string patchedConfigPath)
    {
        var fullPath = ValidatePatchedPath(patchedConfigPath);
        return CoreKind switch
        {
            SupervisedCoreKind.Xray => ["run", "-test", "-c", fullPath],
            SupervisedCoreKind.SingBox => ["check", "-c", fullPath, "--disable-color"],
            _ => throw new CoreSupervisionException("invalid_core_kind", "The core kind is invalid."),
        };
    }

    public IReadOnlyList<string> BuildRunArguments(string patchedConfigPath)
    {
        var fullPath = ValidatePatchedPath(patchedConfigPath);
        var result = (string[])_originalArguments.Clone();
        result[2] = fullPath;
        return result;
    }

    private static string ValidatePatchedPath(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var fullPath = Path.GetFullPath(path);
        if (!Path.IsPathFullyQualified(fullPath) || !string.Equals(Path.GetExtension(fullPath), ".json", StringComparison.OrdinalIgnoreCase))
        {
            throw new CoreSupervisionException("invalid_patched_config_path", "The patched core configuration path is invalid.");
        }

        return fullPath;
    }
}
