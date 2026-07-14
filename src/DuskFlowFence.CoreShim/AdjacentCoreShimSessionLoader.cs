using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using DuskFlowFence.V2rayN.Abstractions.Supervision;

namespace DuskFlowFence.CoreShim;

public static class AdjacentCoreShimSession
{
    private const long MaximumFileBytes = 16 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
        MaxDepth = 8,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    public static string GetPath(string shimExecutablePath)
    {
        return CoreShimSessionFile.GetPath(shimExecutablePath);
    }

    public static bool HasAnySessionEnvironment(
        Func<string, string?> readVariable)
    {
        ArgumentNullException.ThrowIfNull(readVariable);
        return CoreShimEnvironmentVariables.All.Any(
            name => !string.IsNullOrWhiteSpace(readVariable(name)));
    }

    public static async ValueTask<CoreShimSessionSettings> LoadAsync(
        string shimExecutablePath,
        CancellationToken cancellationToken)
    {
        var path = GetPath(shimExecutablePath);
        var file = new FileInfo(path);
        if (!file.Exists
            || file.Length is <= 0 or > MaximumFileBytes
            || (file.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new CoreSupervisionException(
                "session_file_invalid",
                "The adjacent CoreShim session file is missing or invalid.");
        }

        VerifyRestrictedAcl(file);
        try
        {
            await using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                4096,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            var document = await JsonSerializer.DeserializeAsync<CoreShimSessionFileDocument>(
                stream,
                JsonOptions,
                cancellationToken).ConfigureAwait(false)
                ?? throw new CoreSupervisionException(
                    "session_file_empty",
                    "The adjacent CoreShim session file is empty.");
            if (document.SchemaVersion != CoreShimSessionFile.SchemaVersion)
            {
                throw new CoreSupervisionException(
                    "session_file_schema",
                    "The adjacent CoreShim session schema is unsupported.");
            }

            byte[] key;
            try
            {
                key = Convert.FromBase64String(document.SessionKey);
            }
            catch (FormatException exception)
            {
                throw new CoreSupervisionException(
                    "session_file_key",
                    "The adjacent CoreShim session key is invalid.",
                    exception);
            }

            try
            {
                return new CoreShimSessionSettings(
                    document.PipeName,
                    key,
                    document.Generation,
                    document.V2rayNVersion,
                    document.CoreKind);
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
            }
        }
        catch (JsonException exception)
        {
            throw new CoreSupervisionException(
                "session_file_json",
                "The adjacent CoreShim session file is invalid JSON.",
                exception);
        }
        catch (IOException exception)
        {
            throw new CoreSupervisionException(
                "session_file_io",
                "The adjacent CoreShim session file could not be read.",
                exception);
        }
    }

    private static void VerifyRestrictedAcl(FileInfo file)
    {
        var currentUser = WindowsIdentity.GetCurrent().User
            ?? throw new CoreSupervisionException(
                "session_file_identity",
                "The CoreShim process has no Windows user SID.");
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var security = FileSystemAclExtensions.GetAccessControl(
            file,
            AccessControlSections.Access);
        var rules = security.GetAccessRules(
            includeExplicit: true,
            includeInherited: true,
            targetType: typeof(SecurityIdentifier));
        var currentReadable = false;
        var systemReadable = false;
        const FileSystemRights readable =
            FileSystemRights.ReadData |
            FileSystemRights.Read |
            FileSystemRights.ReadAndExecute |
            FileSystemRights.FullControl;

        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.AccessControlType != AccessControlType.Allow)
            {
                continue;
            }

            if (rule.IdentityReference is not SecurityIdentifier sid
                || (!sid.Equals(currentUser) && !sid.Equals(system)))
            {
                throw new CoreSupervisionException(
                    "session_file_acl",
                    "The adjacent CoreShim session file grants access to an unexpected identity.");
            }

            if ((rule.FileSystemRights & readable) != 0)
            {
                currentReadable |= sid.Equals(currentUser);
                systemReadable |= sid.Equals(system);
            }
        }

        if (!currentReadable || (!currentUser.Equals(system) && !systemReadable))
        {
            throw new CoreSupervisionException(
                "session_file_acl",
                "The adjacent CoreShim session file must be readable only by its user and LocalSystem.");
        }
    }

}
