using System.Security.AccessControl;
using System.Security.Principal;

namespace DuskFlowFence.Maintenance;

internal enum InstallTreePrincipalKind
{
    LocalSystem,
    Administrators,
    TrustedInstaller,
    CreatorOwner,
    Users,
    AuthenticatedUsers,
    Everyone,
    Other,
}

internal sealed record InstallTreeAccessRule(
    InstallTreePrincipalKind Principal,
    uint AccessMask,
    bool IsAllow,
    bool IsInheritOnly);

internal sealed record InstallTreeEntry(
    string FullPath,
    bool Exists,
    bool IsDirectory,
    bool IsReparsePoint,
    InstallTreePrincipalKind Owner,
    IReadOnlyList<InstallTreeAccessRule> AccessRules);

internal interface IInstallTreeSecurityPlatform
{
    string ProgramFilesDirectory { get; }

    InstallTreeEntry Inspect(string path);

    IReadOnlyList<string> EnumerateChildren(string directory);
}

internal sealed class InstallTreeSecurityValidator
{
    private const uint GenericAll = 0x10000000U;
    private const uint GenericWrite = 0x40000000U;
    private const uint FileWriteData = 0x00000002U;
    private const uint FileAppendData = 0x00000004U;
    private const uint FileWriteEa = 0x00000010U;
    private const uint FileDeleteChild = 0x00000040U;
    private const uint FileWriteAttributes = 0x00000100U;
    private const uint Delete = 0x00010000U;
    private const uint WriteDac = 0x00040000U;
    private const uint WriteOwner = 0x00080000U;
    private const uint Synchronize = 0x00100000U;
    private const uint FullControl = 0x001F01FFU;
    private const uint Modify = 0x001301BFU;
    private const uint WriteCapabilityMask = GenericAll
        | GenericWrite
        | FileWriteData
        | FileAppendData
        | FileWriteEa
        | FileDeleteChild
        | FileWriteAttributes
        | Delete
        | WriteDac
        | WriteOwner;
    private readonly IInstallTreeSecurityPlatform _platform;

    internal InstallTreeSecurityValidator(IInstallTreeSecurityPlatform platform)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
    }

    internal string ValidateForServiceInstall(string serviceBinary)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceBinary);
        if (!Path.IsPathFullyQualified(serviceBinary))
        {
            throw new InvalidOperationException(
                "The service binary must use an absolute Program Files path.");
        }

        var programFiles = Normalize(_platform.ProgramFilesDirectory);
        var expectedRoot = Normalize(Path.Combine(programFiles, "DuskFlowFence"));
        var expectedService = Normalize(Path.Combine(
            expectedRoot,
            "Service",
            "DuskFlowFence.Service.exe"));
        var actualService = Normalize(serviceBinary);
        if (!string.Equals(actualService, expectedService, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"The LocalSystem service must be installed at the fixed path {expectedService}.");
        }

        ValidateEntry(_platform.Inspect(programFiles), requireFullControl: false);
        var root = _platform.Inspect(expectedRoot);
        ValidateEntry(root, requireFullControl: true);
        if (!root.IsDirectory)
        {
            throw new InvalidOperationException(
                "The fixed DuskFlowFence installation root is not a directory.");
        }

        var pending = new Stack<string>();
        pending.Push(expectedRoot);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (pending.Count > 0)
        {
            var currentPath = Normalize(pending.Pop());
            if (!seen.Add(currentPath))
            {
                throw new InvalidOperationException(
                    "The installation tree contains a directory cycle.");
            }

            var current = _platform.Inspect(currentPath);
            ValidateEntry(current, requireFullControl: true);
            if (!current.IsDirectory)
            {
                continue;
            }

            foreach (var childPath in _platform.EnumerateChildren(currentPath))
            {
                var child = _platform.Inspect(childPath);
                ValidateEntry(child, requireFullControl: true);
                if (child.IsDirectory)
                {
                    pending.Push(child.FullPath);
                }
            }
        }

        foreach (var requiredPath in RequiredRuntimeFiles(expectedRoot))
        {
            var required = _platform.Inspect(requiredPath);
            ValidateEntry(required, requireFullControl: true);
            if (required.IsDirectory)
            {
                throw new InvalidOperationException(
                    $"Required runtime component is not a regular file: {requiredPath}.");
            }
        }

        return expectedRoot;
    }

    private static IEnumerable<string> RequiredRuntimeFiles(string root)
    {
        yield return Path.Combine(root, "Service", "DuskFlowFence.Service.exe");
        yield return Path.Combine(root, "App", "DuskFlowFence.App.exe");
        yield return Path.Combine(root, "CoreShim", "DuskFlowFence.CoreShim.exe");
        yield return Path.Combine(root, "DnsBroker", "DuskFlowFence.DnsBroker.exe");
        yield return Path.Combine(root, "DirectRelay", "DuskFlowFence.DirectRelay.exe");
        yield return Path.Combine(root, "Maintenance", "DuskFlowFence.Maintenance.exe");
    }

    private static void ValidateEntry(
        InstallTreeEntry entry,
        bool requireFullControl)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (!entry.Exists)
        {
            throw new InvalidOperationException(
                $"Required installation path is missing: {entry.FullPath}.");
        }

        if (entry.IsReparsePoint)
        {
            throw new InvalidOperationException(
                $"Installation paths cannot be reparse points: {entry.FullPath}.");
        }

        if (entry.Owner is not InstallTreePrincipalKind.LocalSystem
            and not InstallTreePrincipalKind.Administrators
            and not InstallTreePrincipalKind.TrustedInstaller)
        {
            throw new InvalidOperationException(
                $"Installation path has an untrusted owner: {entry.FullPath}.");
        }

        var systemControl = false;
        var administratorsControl = false;
        foreach (var rule in entry.AccessRules)
        {
            if (!rule.IsAllow || rule.IsInheritOnly)
            {
                continue;
            }

            var writable = (rule.AccessMask & WriteCapabilityMask) != 0;
            var trustedWriter = rule.Principal is InstallTreePrincipalKind.LocalSystem
                or InstallTreePrincipalKind.Administrators
                or InstallTreePrincipalKind.TrustedInstaller;
            if (writable && !trustedWriter)
            {
                throw new InvalidOperationException(
                    $"Installation path grants write capability to an untrusted principal: {entry.FullPath}.");
            }

            var hasRequiredControl = requireFullControl
                ? HasFullControl(rule.AccessMask)
                : HasModifyControl(rule.AccessMask);
            systemControl |= rule.Principal == InstallTreePrincipalKind.LocalSystem
                && hasRequiredControl;
            administratorsControl |= rule.Principal == InstallTreePrincipalKind.Administrators
                && hasRequiredControl;
        }

        if (!systemControl || !administratorsControl)
        {
            throw new InvalidOperationException(
                $"Installation path does not grant SYSTEM and Administrators the required control: {entry.FullPath}.");
        }
    }

    private static bool HasFullControl(uint mask) =>
        (mask & GenericAll) != 0 || (mask & FullControl) == FullControl;

    private static bool HasModifyControl(uint mask) =>
        HasFullControl(mask)
        || (mask & (Modify & ~Synchronize)) == (Modify & ~Synchronize);

    private static string Normalize(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (!Path.IsPathFullyQualified(path))
        {
            throw new InvalidOperationException("A security validation path is not absolute.");
        }

        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
    }
}

internal sealed class WindowsInstallTreeSecurityPlatform : IInstallTreeSecurityPlatform
{
    private static readonly SecurityIdentifier LocalSystem = new(
        WellKnownSidType.LocalSystemSid,
        null);
    private static readonly SecurityIdentifier Administrators = new(
        WellKnownSidType.BuiltinAdministratorsSid,
        null);
    private static readonly SecurityIdentifier Users = new(
        WellKnownSidType.BuiltinUsersSid,
        null);
    private static readonly SecurityIdentifier AuthenticatedUsers = new(
        WellKnownSidType.AuthenticatedUserSid,
        null);
    private static readonly SecurityIdentifier Everyone = new(
        WellKnownSidType.WorldSid,
        null);
    private static readonly SecurityIdentifier CreatorOwner = new(
        WellKnownSidType.CreatorOwnerSid,
        null);
    private const string TrustedInstallerSid =
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    public string ProgramFilesDirectory
    {
        get
        {
            var path = Environment.GetFolderPath(
                Environment.SpecialFolder.ProgramFiles,
                Environment.SpecialFolderOption.DoNotVerify);
            if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path))
            {
                throw new InvalidOperationException("The 64-bit Program Files path is unavailable.");
            }

            return path;
        }
    }

    public InstallTreeEntry Inspect(string path)
    {
        var fullPath = Path.GetFullPath(path);
        var directory = new DirectoryInfo(fullPath);
        FileSystemInfo info = directory.Exists
            ? directory
            : new FileInfo(fullPath);
        if (!info.Exists)
        {
            return new InstallTreeEntry(
                fullPath,
                Exists: false,
                IsDirectory: false,
                IsReparsePoint: false,
                InstallTreePrincipalKind.Other,
                []);
        }

        FileSystemSecurity security = info is DirectoryInfo directoryInfo
            ? FileSystemAclExtensions.GetAccessControl(
                directoryInfo,
                AccessControlSections.Access | AccessControlSections.Owner)
            : FileSystemAclExtensions.GetAccessControl(
                (FileInfo)info,
                AccessControlSections.Access | AccessControlSections.Owner);
        var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        var rules = security.GetAccessRules(
                includeExplicit: true,
                includeInherited: true,
                targetType: typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Select(rule => new InstallTreeAccessRule(
                Classify((SecurityIdentifier)rule.IdentityReference),
                unchecked((uint)(int)rule.FileSystemRights),
                rule.AccessControlType == AccessControlType.Allow,
                (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0))
            .ToArray();
        return new InstallTreeEntry(
            fullPath,
            Exists: true,
            IsDirectory: info is DirectoryInfo,
            (info.Attributes & FileAttributes.ReparsePoint) != 0,
            owner is null ? InstallTreePrincipalKind.Other : Classify(owner),
            rules);
    }

    public IReadOnlyList<string> EnumerateChildren(string directory) =>
        new DirectoryInfo(Path.GetFullPath(directory))
            .EnumerateFileSystemInfos("*", SearchOption.TopDirectoryOnly)
            .Select(static entry => entry.FullName)
            .ToArray();

    private static InstallTreePrincipalKind Classify(SecurityIdentifier sid)
    {
        if (sid.Equals(LocalSystem))
        {
            return InstallTreePrincipalKind.LocalSystem;
        }

        if (sid.Equals(Administrators))
        {
            return InstallTreePrincipalKind.Administrators;
        }

        if (string.Equals(sid.Value, TrustedInstallerSid, StringComparison.Ordinal))
        {
            return InstallTreePrincipalKind.TrustedInstaller;
        }

        if (sid.Equals(CreatorOwner))
        {
            return InstallTreePrincipalKind.CreatorOwner;
        }

        if (sid.Equals(Users))
        {
            return InstallTreePrincipalKind.Users;
        }

        if (sid.Equals(AuthenticatedUsers))
        {
            return InstallTreePrincipalKind.AuthenticatedUsers;
        }

        return sid.Equals(Everyone)
            ? InstallTreePrincipalKind.Everyone
            : InstallTreePrincipalKind.Other;
    }
}
