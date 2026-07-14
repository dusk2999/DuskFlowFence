using System.Security.AccessControl;
using System.Security.Principal;
using DuskFlowFence.Network.Windows;

namespace DuskFlowFence.Tests.Integration.Network;

[TestClass]
public sealed class WindowsJournalFileProtectorTests
{
    [TestMethod]
    public void ProtectRemovesInheritanceAndAllowsOnlySystemAndAdministrators()
    {
        var directory = Path.Combine(
            Path.GetTempPath(),
            $"DuskFlowFence-Acl-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "recovery.json");
        File.WriteAllText(path, "{}");

        try
        {
            var protector = new WindowsJournalFileProtector();
            protector.Protect(path);

            var security = new FileInfo(path).GetAccessControl(
                AccessControlSections.Access);
            Assert.IsTrue(security.AreAccessRulesProtected);
            var rules = security.GetAccessRules(
                    includeExplicit: true,
                    includeInherited: true,
                    typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>()
                .ToArray();
            Assert.HasCount(2, rules);
            Assert.IsTrue(rules.All(static rule =>
                rule.AccessControlType == AccessControlType.Allow
                && rule.FileSystemRights.HasFlag(FileSystemRights.FullControl)
                && rule.IdentityReference is SecurityIdentifier identifier
                && (identifier.IsWellKnown(WellKnownSidType.LocalSystemSid)
                    || identifier.IsWellKnown(
                        WellKnownSidType.BuiltinAdministratorsSid))));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}
