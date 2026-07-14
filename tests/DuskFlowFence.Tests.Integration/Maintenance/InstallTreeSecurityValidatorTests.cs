using DuskFlowFence.Maintenance;

namespace DuskFlowFence.Tests.Integration.Maintenance;

[TestClass]
public sealed class InstallTreeSecurityValidatorTests
{
    private const uint GenericAll = 0x10000000U;
    private const uint GenericWrite = 0x40000000U;

    [TestMethod]
    public void FixedProgramFilesTreeWithTrustedAclIsAccepted()
    {
        var platform = SecureTree();
        var service = Path.Combine(
            platform.ProgramFilesDirectory,
            "DuskFlowFence",
            "Service",
            "DuskFlowFence.Service.exe");

        var root = new InstallTreeSecurityValidator(platform)
            .ValidateForServiceInstall(service);

        Assert.AreEqual(
            Path.Combine(platform.ProgramFilesDirectory, "DuskFlowFence"),
            root);
    }

    [TestMethod]
    public void UserSelectedPathOutsideFixedProgramFilesRootIsRejected()
    {
        var platform = SecureTree();

        var exception = Assert.ThrowsExactly<InvalidOperationException>(() =>
            new InstallTreeSecurityValidator(platform).ValidateForServiceInstall(
                @"C:\Users\student\DuskFlowFence\Service\DuskFlowFence.Service.exe"));

        StringAssert.Contains(exception.Message, "fixed path");
    }

    [TestMethod]
    public void ReparsePointAnywhereInRuntimeTreeIsRejected()
    {
        var platform = SecureTree();
        var brokerDirectory = Path.Combine(
            platform.ProgramFilesDirectory,
            "DuskFlowFence",
            "DnsBroker");
        platform.Replace(
            brokerDirectory,
            platform.Inspect(brokerDirectory) with { IsReparsePoint = true });

        var exception = Assert.ThrowsExactly<InvalidOperationException>(() =>
            Validate(platform));

        StringAssert.Contains(exception.Message, "reparse point");
    }

    [TestMethod]
    public void BroadWriteGrantOnInstallRootIsRejected()
    {
        var platform = SecureTree();
        var root = Path.Combine(platform.ProgramFilesDirectory, "DuskFlowFence");
        var current = platform.Inspect(root);
        platform.Replace(
            root,
            current with
            {
                AccessRules =
                [
                    .. current.AccessRules,
                    new InstallTreeAccessRule(
                        InstallTreePrincipalKind.Users,
                        GenericWrite,
                        IsAllow: true,
                        IsInheritOnly: false),
                ],
            });

        var exception = Assert.ThrowsExactly<InvalidOperationException>(() =>
            Validate(platform));

        StringAssert.Contains(exception.Message, "untrusted principal");
    }

    [TestMethod]
    public void WritableDependencyFileIsRejectedEvenWhenDirectoriesAreSafe()
    {
        var platform = SecureTree();
        var dependency = Path.Combine(
            platform.ProgramFilesDirectory,
            "DuskFlowFence",
            "Service",
            "DuskFlowFence.Network.Windows.dll");
        var current = platform.Inspect(dependency);
        platform.Replace(
            dependency,
            current with
            {
                AccessRules =
                [
                    .. current.AccessRules,
                    new InstallTreeAccessRule(
                        InstallTreePrincipalKind.AuthenticatedUsers,
                        GenericWrite,
                        IsAllow: true,
                        IsInheritOnly: false),
                ],
            });

        var exception = Assert.ThrowsExactly<InvalidOperationException>(() =>
            Validate(platform));

        StringAssert.Contains(exception.Message, dependency);
    }

    [TestMethod]
    public void MissingAdministratorControlIsRejected()
    {
        var platform = SecureTree();
        var service = Path.Combine(
            platform.ProgramFilesDirectory,
            "DuskFlowFence",
            "Service",
            "DuskFlowFence.Service.exe");
        var current = platform.Inspect(service);
        platform.Replace(
            service,
            current with
            {
                AccessRules = current.AccessRules
                    .Where(static rule =>
                        rule.Principal != InstallTreePrincipalKind.Administrators)
                    .ToArray(),
            });

        var exception = Assert.ThrowsExactly<InvalidOperationException>(() =>
            Validate(platform));

        StringAssert.Contains(exception.Message, "SYSTEM and Administrators");
    }

    private static void Validate(FakeInstallTreeSecurityPlatform platform)
    {
        var service = Path.Combine(
            platform.ProgramFilesDirectory,
            "DuskFlowFence",
            "Service",
            "DuskFlowFence.Service.exe");
        _ = new InstallTreeSecurityValidator(platform)
            .ValidateForServiceInstall(service);
    }

    private static FakeInstallTreeSecurityPlatform SecureTree()
    {
        var platform = new FakeInstallTreeSecurityPlatform(@"C:\Program Files");
        platform.AddDirectory(platform.ProgramFilesDirectory);
        var root = Path.Combine(platform.ProgramFilesDirectory, "DuskFlowFence");
        platform.AddDirectory(root, platform.ProgramFilesDirectory);
        foreach (var component in new[]
                 {
                     "App",
                     "Service",
                     "CoreShim",
                     "DnsBroker",
                     "DirectRelay",
                     "Maintenance",
                 })
        {
            var directory = Path.Combine(root, component);
            platform.AddDirectory(directory, root);
            platform.AddFile(
                Path.Combine(directory, $"DuskFlowFence.{component}.exe"),
                directory);
        }

        platform.AddFile(
            Path.Combine(root, "Service", "DuskFlowFence.Network.Windows.dll"),
            Path.Combine(root, "Service"));
        return platform;
    }

    private sealed class FakeInstallTreeSecurityPlatform(string programFiles) :
        IInstallTreeSecurityPlatform
    {
        private readonly Dictionary<string, InstallTreeEntry> _entries =
            new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, List<string>> _children =
            new(StringComparer.OrdinalIgnoreCase);

        public string ProgramFilesDirectory { get; } = programFiles;

        public InstallTreeEntry Inspect(string path)
        {
            var normalized = Normalize(path);
            return _entries.TryGetValue(normalized, out var entry)
                ? entry
                : new InstallTreeEntry(
                    normalized,
                    Exists: false,
                    IsDirectory: false,
                    IsReparsePoint: false,
                    InstallTreePrincipalKind.Other,
                    []);
        }

        public IReadOnlyList<string> EnumerateChildren(string directory) =>
            _children.TryGetValue(Normalize(directory), out var children)
                ? children
                : [];

        internal void AddDirectory(string path, string? parent = null) =>
            Add(path, isDirectory: true, parent);

        internal void AddFile(string path, string parent) =>
            Add(path, isDirectory: false, parent);

        internal void Replace(string path, InstallTreeEntry entry) =>
            _entries[Normalize(path)] = entry with { FullPath = Normalize(path) };

        private void Add(string path, bool isDirectory, string? parent)
        {
            var normalized = Normalize(path);
            _entries[normalized] = new InstallTreeEntry(
                normalized,
                Exists: true,
                isDirectory,
                IsReparsePoint: false,
                InstallTreePrincipalKind.Administrators,
                [
                    new InstallTreeAccessRule(
                        InstallTreePrincipalKind.LocalSystem,
                        GenericAll,
                        IsAllow: true,
                        IsInheritOnly: false),
                    new InstallTreeAccessRule(
                        InstallTreePrincipalKind.Administrators,
                        GenericAll,
                        IsAllow: true,
                        IsInheritOnly: false),
                    new InstallTreeAccessRule(
                        InstallTreePrincipalKind.Users,
                        0x80000000U,
                        IsAllow: true,
                        IsInheritOnly: false),
                ]);
            if (parent is not null)
            {
                var normalizedParent = Normalize(parent);
                if (!_children.TryGetValue(normalizedParent, out var children))
                {
                    children = [];
                    _children.Add(normalizedParent, children);
                }

                children.Add(normalized);
            }
        }

        private static string Normalize(string path) =>
            Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
    }
}
