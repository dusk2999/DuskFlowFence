using System.Diagnostics;

namespace DuskFlowFence.Maintenance;

internal static class WindowsServiceProductIdentity
{
    internal const string ServiceExecutableName = "DuskFlowFence.Service.exe";
    internal const string MaintenanceExecutableName = "DuskFlowFence.Maintenance.exe";
    internal const string ProductName = "DuskFlowFence";
    internal const string CompanyName = "DuskFlowFence contributors";

    internal static string VerifyOwnedServiceCommand(string binaryPath)
    {
        if (!TryParseExecutablePath(binaryPath, out var executablePath))
        {
            throw new InvalidOperationException(
                "The existing same-name service has an unsupported or ambiguous binary path and is not accepted as DuskFlowFence-owned.");
        }

        VerifyOwnedExecutable(executablePath);
        return executablePath;
    }

    internal static string VerifyOwnedExecutable(string executablePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        if (!Path.IsPathFullyQualified(executablePath))
        {
            throw new InvalidOperationException(
                "The DuskFlowFence service executable path is not absolute.");
        }

        var fullPath = Path.GetFullPath(executablePath);
        if (!IsExpectedServiceLayout(fullPath, out var installationRoot))
        {
            throw new InvalidOperationException(
                "The existing same-name service is outside the trusted DuskFlowFence installation layout.");
        }

        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException(
                "The existing same-name service executable is missing, so product ownership cannot be established.",
                fullPath);
        }

        RejectReparsePath(fullPath);
        VerifyProductMetadata(
            fullPath,
            expectedDescription: "DuskFlowFence.Service",
            expectedOriginalFilename: "DuskFlowFence.Service.dll");

        var maintenancePath = Path.Combine(
            installationRoot,
            "Maintenance",
            MaintenanceExecutableName);
        if (!File.Exists(maintenancePath))
        {
            throw new InvalidOperationException(
                "The existing same-name service has no DuskFlowFence maintenance-layout marker.");
        }

        RejectReparsePath(maintenancePath);
        VerifyProductMetadata(
            maintenancePath,
            expectedDescription: "DuskFlowFence.Maintenance",
            expectedOriginalFilename: "DuskFlowFence.Maintenance.dll");
        return fullPath;
    }

    internal static void VerifyMatchesExpectedExecutable(
        string serviceBinaryCommand,
        string expectedExecutablePath)
    {
        var actual = VerifyOwnedServiceCommand(serviceBinaryCommand);
        var expected = VerifyOwnedExecutable(expectedExecutablePath);
        if (!string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "The same-name service binary does not match this DuskFlowFence installation; it will not be deleted.");
        }
    }

    internal static bool TryParseExecutablePath(
        string binaryPath,
        out string executablePath)
    {
        executablePath = string.Empty;
        if (string.IsNullOrWhiteSpace(binaryPath))
        {
            return false;
        }

        var candidate = binaryPath.Trim();
        if (candidate[0] == '"')
        {
            var closingQuote = candidate.IndexOf('"', 1);
            if (closingQuote <= 1
                || candidate[(closingQuote + 1)..].Trim().Length != 0)
            {
                return false;
            }

            candidate = candidate[1..closingQuote];
        }
        else if (candidate.Contains('"'))
        {
            return false;
        }

        if (!Path.IsPathFullyQualified(candidate))
        {
            return false;
        }

        try
        {
            executablePath = Path.GetFullPath(candidate);
            return true;
        }
        catch (Exception exception) when (exception is ArgumentException
            or NotSupportedException
            or PathTooLongException)
        {
            return false;
        }
    }

    internal static bool IsExpectedServiceLayout(
        string executablePath,
        out string installationRoot)
    {
        installationRoot = string.Empty;
        if (!string.Equals(
                Path.GetFileName(executablePath),
                ServiceExecutableName,
                StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var serviceDirectory = Path.GetDirectoryName(executablePath);
        if (string.IsNullOrWhiteSpace(serviceDirectory)
            || !string.Equals(
                Path.GetFileName(serviceDirectory),
                "Service",
                StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var parent = Directory.GetParent(serviceDirectory);
        if (parent is null)
        {
            return false;
        }

        installationRoot = parent.FullName;
        return true;
    }

    internal static bool HasTrustedProductMetadata(
        string? productName,
        string? companyName,
        string? fileDescription,
        string? originalFilename,
        string expectedDescription,
        string expectedOriginalFilename) =>
        string.Equals(productName, ProductName, StringComparison.Ordinal)
        && string.Equals(companyName, CompanyName, StringComparison.Ordinal)
        && string.Equals(fileDescription, expectedDescription, StringComparison.Ordinal)
        && string.Equals(originalFilename, expectedOriginalFilename, StringComparison.Ordinal);

    private static void VerifyProductMetadata(
        string path,
        string expectedDescription,
        string expectedOriginalFilename)
    {
        var version = FileVersionInfo.GetVersionInfo(path);
        if (!HasTrustedProductMetadata(
                version.ProductName,
                version.CompanyName,
                version.FileDescription,
                version.OriginalFilename,
                expectedDescription,
                expectedOriginalFilename))
        {
            throw new InvalidOperationException(
                "The existing same-name service executable does not carry the trusted DuskFlowFence product marker.");
        }
    }

    private static void RejectReparsePath(string path)
    {
        var fullPath = Path.GetFullPath(path);
        var root = Path.GetPathRoot(fullPath)
            ?? throw new InvalidOperationException("The product path has no volume root.");
        var current = root;
        foreach (var component in fullPath[root.Length..].Split(
                     [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar],
                     StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, component);
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
            {
                throw new InvalidOperationException(
                    "The DuskFlowFence product path traverses a reparse point.");
            }
        }
    }
}
