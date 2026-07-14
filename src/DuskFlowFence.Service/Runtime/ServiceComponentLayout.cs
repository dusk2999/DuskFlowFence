namespace DuskFlowFence.Service.Runtime;

internal sealed record ServiceComponentLayout(
    ProtectionExecutablePaths ProtectionExecutables,
    string TrustedAppPath)
{
    public static ServiceComponentLayout Create(
        string processPath,
        string baseDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(processPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(baseDirectory);
        if (!Path.IsPathFullyQualified(processPath)
            || !Path.IsPathFullyQualified(baseDirectory))
        {
            throw new ArgumentException(
                "Service component identities must be rooted absolute paths.");
        }

        var servicePath = Path.GetFullPath(processPath);
        var normalizedBase = Path.GetFullPath(baseDirectory)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var packagedLayout = string.Equals(
            Path.GetFileName(normalizedBase),
            "Service",
            StringComparison.OrdinalIgnoreCase);
        var installRoot = packagedLayout
            ? Directory.GetParent(normalizedBase)?.FullName
                ?? throw new InvalidOperationException(
                    "The installed Service directory has no parent directory.")
            : normalizedBase;

        string Component(string directory, string fileName) =>
            Path.GetFullPath(packagedLayout
                ? Path.Combine(installRoot, directory, fileName)
                : Path.Combine(normalizedBase, fileName));

        return new ServiceComponentLayout(
            new ProtectionExecutablePaths(
                servicePath,
                Component("DnsBroker", "DuskFlowFence.DnsBroker.exe"),
                Component("DirectRelay", "DuskFlowFence.DirectRelay.exe"),
                Component("CoreShim", "DuskFlowFence.CoreShim.exe")),
            Component("App", "DuskFlowFence.App.exe"));
    }

    /// <summary>
    /// Performs all component filesystem reads as one explicit post-recovery
    /// preflight step.  <see cref="Create"/> only derives stable identities so
    /// bootstrap recovery can compile its fail-closed guard even when a later
    /// component check will fail.
    /// </summary>
    public void ValidateRuntimeComponents()
    {
        ValidateRegularExecutable(
            ProtectionExecutables.DnsBroker,
            "DnsBroker/DuskFlowFence.DnsBroker.exe");
        ValidateRegularExecutable(
            ProtectionExecutables.DirectRelay,
            "DirectRelay/DuskFlowFence.DirectRelay.exe");
        ValidateRegularExecutable(
            ProtectionExecutables.CoreShim,
            "CoreShim/DuskFlowFence.CoreShim.exe");
        ValidateRegularExecutable(
            TrustedAppPath,
            "App/DuskFlowFence.App.exe");
    }

    private static void ValidateRegularExecutable(string path, string identity)
    {
        if (!File.Exists(path)
            || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        {
            throw new FileNotFoundException(
                $"Required DuskFlowFence component is missing or unsafe: {identity}.",
                path);
        }
    }
}
