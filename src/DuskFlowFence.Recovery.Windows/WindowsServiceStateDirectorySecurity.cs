using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace DuskFlowFence.Recovery.Windows;

public interface IServiceStateDirectorySecurity
{
    void Prepare(DuskFlowFenceProgramDataPaths paths);

    void Validate(DuskFlowFenceProgramDataPaths paths);
}

/// <summary>
/// Protects the ancestors of service-owned state so an unprivileged user
/// cannot delete or replace an otherwise protected readiness marker through a
/// writable parent directory.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsServiceStateDirectorySecurity
    : IServiceStateDirectorySecurity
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

    public void Prepare(DuskFlowFenceProgramDataPaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        PrepareDirectory(paths.RootDirectory, allowUsersToTraverse: true);
        PrepareDirectory(paths.StateDirectory, allowUsersToTraverse: false);
    }

    public void Validate(DuskFlowFenceProgramDataPaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ValidateDirectory(paths.RootDirectory, allowUsersToTraverse: true);
        ValidateDirectory(paths.StateDirectory, allowUsersToTraverse: false);
    }

    private static void PrepareDirectory(string path, bool allowUsersToTraverse)
    {
        if (!Path.IsPathFullyQualified(path))
        {
            throw new ArgumentException("A protected state directory must be absolute.", nameof(path));
        }

        Directory.CreateDirectory(path);
        var directory = new DirectoryInfo(Path.GetFullPath(path));
        if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new InvalidDataException(
                "A service state directory cannot be a reparse point.");
        }

        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(Administrators);
        security.AddAccessRule(CreateRule(LocalSystem, FileSystemRights.FullControl));
        security.AddAccessRule(CreateRule(Administrators, FileSystemRights.FullControl));
        if (allowUsersToTraverse)
        {
            security.AddAccessRule(CreateRule(Users, FileSystemRights.ReadAndExecute));
        }

        FileSystemAclExtensions.SetAccessControl(directory, security);
        ValidateDirectory(path, allowUsersToTraverse);
    }

    private static void ValidateDirectory(string path, bool allowUsersToTraverse)
    {
        var directory = new DirectoryInfo(Path.GetFullPath(path));
        if (!directory.Exists
            || (directory.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new InvalidDataException(
                "A protected service state directory is missing or is a reparse point.");
        }

        var security = FileSystemAclExtensions.GetAccessControl(
            directory,
            AccessControlSections.Access | AccessControlSections.Owner);
        if (!security.AreAccessRulesProtected)
        {
            throw new InvalidDataException(
                "A protected service state directory inherits permissions.");
        }

        var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner is null
            || (!owner.Equals(LocalSystem) && !owner.Equals(Administrators)))
        {
            throw new InvalidDataException(
                "A protected service state directory has an untrusted owner.");
        }

        var systemFull = false;
        var administratorsFull = false;
        var usersTraverse = false;
        foreach (FileSystemAccessRule rule in security.GetAccessRules(
                     includeExplicit: true,
                     includeInherited: true,
                     targetType: typeof(SecurityIdentifier)))
        {
            if (rule.IsInherited
                || rule.AccessControlType != AccessControlType.Allow
                || rule.IdentityReference is not SecurityIdentifier sid)
            {
                throw new InvalidDataException(
                    "A protected service state directory contains an unexpected ACL entry.");
            }

            if (sid.Equals(LocalSystem))
            {
                systemFull |= HasFullControl(rule.FileSystemRights);
            }
            else if (sid.Equals(Administrators))
            {
                administratorsFull |= HasFullControl(rule.FileSystemRights);
            }
            else if (allowUsersToTraverse
                     && sid.Equals(Users)
                     && !HasWriteCapability(rule.FileSystemRights))
            {
                usersTraverse |= (rule.FileSystemRights & FileSystemRights.ReadAndExecute)
                    == FileSystemRights.ReadAndExecute;
            }
            else
            {
                throw new InvalidDataException(
                    "A protected service state directory grants an unexpected identity access.");
            }
        }

        if (!systemFull || !administratorsFull || (allowUsersToTraverse && !usersTraverse))
        {
            throw new InvalidDataException(
                "A protected service state directory is missing required access rules.");
        }
    }

    private static FileSystemAccessRule CreateRule(
        SecurityIdentifier sid,
        FileSystemRights rights) =>
        new(
            sid,
            rights,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow);

    private static bool HasFullControl(FileSystemRights rights) =>
        (rights & FileSystemRights.FullControl) == FileSystemRights.FullControl
        || (unchecked((uint)(int)rights) & 0x10000000U) != 0;

    private static bool HasWriteCapability(FileSystemRights rights)
    {
        const uint genericWrite = 0x40000000U;
        const uint genericAll = 0x10000000U;
        var raw = unchecked((uint)(int)rights);
        var explicitWrite = FileSystemRights.Write
            | FileSystemRights.Modify
            | FileSystemRights.Delete
            | FileSystemRights.ChangePermissions
            | FileSystemRights.TakeOwnership;
        return (raw & (genericWrite | genericAll)) != 0
            || (rights & explicitWrite) != 0;
    }
}
