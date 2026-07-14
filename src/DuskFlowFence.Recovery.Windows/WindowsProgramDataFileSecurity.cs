using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using DuskFlowFence.Recovery;

namespace DuskFlowFence.Recovery.Windows;

[SupportedOSPlatform("windows")]
public sealed class WindowsProgramDataFileSecurity :
    IJournalFileProtector,
    IProtectedFileAccessValidator
{
    private static readonly SecurityIdentifier LocalSystem = new(
        WellKnownSidType.LocalSystemSid,
        null);
    private static readonly SecurityIdentifier Administrators = new(
        WellKnownSidType.BuiltinAdministratorsSid,
        null);

    public void Protect(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var file = RequireRegularFile(path);
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(CreateFullControl(LocalSystem));
        security.AddAccessRule(CreateFullControl(Administrators));
        FileSystemAclExtensions.SetAccessControl(file, security);
    }

    public void Validate(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var file = RequireRegularFile(path);
        var security = FileSystemAclExtensions.GetAccessControl(
            file,
            AccessControlSections.Access);
        if (!security.AreAccessRulesProtected)
        {
            throw new DnsCheckpointStoreException(
                "The DNS checkpoint ACL inherits permissions.");
        }

        var rules = security.GetAccessRules(
            includeExplicit: true,
            includeInherited: true,
            targetType: typeof(SecurityIdentifier));
        var systemAllowed = false;
        var administratorsAllowed = false;
        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.IsInherited
                || rule.AccessControlType != AccessControlType.Allow
                || rule.IdentityReference is not SecurityIdentifier sid
                || (!sid.Equals(LocalSystem) && !sid.Equals(Administrators)))
            {
                throw new DnsCheckpointStoreException(
                    "The DNS checkpoint grants access to an unexpected identity.");
            }

            systemAllowed |= sid.Equals(LocalSystem)
                && (rule.FileSystemRights & FileSystemRights.FullControl)
                    == FileSystemRights.FullControl;
            administratorsAllowed |= sid.Equals(Administrators)
                && (rule.FileSystemRights & FileSystemRights.FullControl)
                    == FileSystemRights.FullControl;
        }

        if (!systemAllowed || !administratorsAllowed)
        {
            throw new DnsCheckpointStoreException(
                "The DNS checkpoint ACL is missing System or Administrators.");
        }
    }

    private static FileInfo RequireRegularFile(string path)
    {
        if (!Path.IsPathFullyQualified(path))
        {
            throw new ArgumentException(
                "A protected ProgramData path must be absolute.",
                nameof(path));
        }

        var file = new FileInfo(Path.GetFullPath(path));
        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new DnsCheckpointStoreException(
                "The protected ProgramData path is missing or is a reparse point.");
        }

        return file;
    }

    private static FileSystemAccessRule CreateFullControl(
        SecurityIdentifier sid)
    {
        return new FileSystemAccessRule(
            sid,
            FileSystemRights.FullControl,
            InheritanceFlags.None,
            PropagationFlags.None,
            AccessControlType.Allow);
    }
}
