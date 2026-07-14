using DuskFlowFence.Service.Coordination;

namespace DuskFlowFence.Service.Runtime;

/// <summary>
/// Builds the complete application-identity set that must be guarded before
/// v2rayN can change its active standard core. Existing sibling core binaries
/// are included proactively so a core-type switch is fail-closed before the
/// process monitor observes the new PID.
/// </summary>
internal static class V2rayNProtectedCorePathSet
{
    private static readonly HashSet<string> StandardCoreFileNames = new(
        ["xray.exe", "sing-box.exe", "sing-box-client.exe", "sing_box.exe"],
        StringComparer.OrdinalIgnoreCase);

    public static string[] Create(
        RuntimeObservation observation,
        IEnumerable<string>? additionalPaths = null)
    {
        ArgumentNullException.ThrowIfNull(observation);
        var paths = new List<string>();
        if (observation.V2rayN.CoreExecutablePath is { } observedCorePath)
        {
            AddRequiredPath(paths, observedCorePath, "observed core");
        }

        AddExistingStandardCorePaths(paths, observation.V2rayN.ExecutablePath);
        foreach (var additionalPath in additionalPaths ?? [])
        {
            AddRequiredPath(paths, additionalPath, "additional protected core");
        }

        var result = paths
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        if (result.Length == 0)
        {
            throw new ProtectionCoordinatorException(
                "runtime.protected-core-unidentified",
                "Every possible protected core path must be identified before installing a guard.");
        }

        return result;
    }

    private static void AddExistingStandardCorePaths(
        List<string> paths,
        string? v2rayNExecutablePath)
    {
        if (string.IsNullOrWhiteSpace(v2rayNExecutablePath))
        {
            return;
        }

        try
        {
            var executable = Path.GetFullPath(v2rayNExecutablePath);
            if (!Path.IsPathFullyQualified(executable) ||
                !string.Equals(
                    Path.GetFileName(executable),
                    "v2rayN.exe",
                    StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            var root = Path.GetDirectoryName(executable)!;
            var bin = Path.Combine(root, "bin");
            if (!IsRegularDirectory(bin))
            {
                return;
            }

            AddCandidatesInDirectory(paths, bin);
            foreach (var child in Directory.EnumerateDirectories(
                         bin,
                         "*",
                         SearchOption.TopDirectoryOnly))
            {
                if (IsRegularDirectory(child))
                {
                    AddCandidatesInDirectory(paths, child);
                }
            }
        }
        catch (Exception exception) when (
            exception is ArgumentException or
                IOException or
                NotSupportedException or
                UnauthorizedAccessException)
        {
            // Discovery is additive. The currently observed core remains a
            // required identity, and unreadable sibling paths are never trusted.
        }
    }

    private static void AddCandidatesInDirectory(List<string> paths, string directory)
    {
        foreach (var file in Directory.EnumerateFiles(
                     directory,
                     "*.exe",
                     SearchOption.TopDirectoryOnly))
        {
            if (!StandardCoreFileNames.Contains(Path.GetFileName(file)) ||
                !IsRegularFile(file))
            {
                continue;
            }

            paths.Add(Path.GetFullPath(file));
        }
    }

    private static bool IsRegularDirectory(string path) =>
        Directory.Exists(path) &&
        !File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint);

    private static bool IsRegularFile(string path) =>
        File.Exists(path) &&
        !File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint);

    internal static void AddRequiredPath(
        List<string> paths,
        string path,
        string identity)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new ProtectionCoordinatorException(
                "runtime.protected-core-identity-incomplete",
                $"The {identity} path is missing, so a guard cannot safely be installed.");
        }

        if (!Path.IsPathFullyQualified(path) ||
            !string.Equals(Path.GetExtension(path), ".exe", StringComparison.OrdinalIgnoreCase))
        {
            throw new ProtectionCoordinatorException(
                "runtime.protected-core-identity-invalid",
                $"The {identity} path is not an absolute executable identity.");
        }

        paths.Add(Path.GetFullPath(path));
    }
}
