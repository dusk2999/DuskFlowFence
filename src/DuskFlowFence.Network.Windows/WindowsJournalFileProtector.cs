using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using DuskFlowFence.Recovery;

namespace DuskFlowFence.Network.Windows;

[SupportedOSPlatform("windows")]
public sealed class WindowsJournalFileProtector : IJournalFileProtector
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
        if (!Path.IsPathFullyQualified(path))
        {
            throw new ArgumentException("The protected file path must be absolute.", nameof(path));
        }

        var file = new FileInfo(path);
        if (!file.Exists)
        {
            throw new FileNotFoundException(
                "The recovery journal must exist before its ACL is applied.",
                path);
        }

        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(CreateFullControlRule(LocalSystem));
        security.AddAccessRule(CreateFullControlRule(Administrators));
        file.SetAccessControl(security);
    }

    private static FileSystemAccessRule CreateFullControlRule(
        IdentityReference identity)
    {
        return new FileSystemAccessRule(
            identity,
            FileSystemRights.FullControl,
            InheritanceFlags.None,
            PropagationFlags.None,
            AccessControlType.Allow);
    }
}
