using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using DuskFlowFence.V2rayN.Abstractions.Supervision;

namespace DuskFlowFence.Service.Runtime;

public sealed record SessionConfigurationReceipt(
    string Path,
    string AppliedSha256,
    string Purpose);

public enum SessionConfigurationRestoreStatus
{
    Removed,
    AlreadyAbsent,
    ExternalModificationConflict,
}

[SupportedOSPlatform("windows")]
public static class WindowsSessionConfigurationWriter
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = false,
    };

    public static async ValueTask<SessionConfigurationReceipt> CreateAsync<T>(
        string path,
        T document,
        string purpose,
        SecurityIdentifier allowedChildSid,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(document);
        ArgumentException.ThrowIfNullOrWhiteSpace(purpose);
        ArgumentNullException.ThrowIfNull(allowedChildSid);
        var fullPath = Path.GetFullPath(path);
        if (!Path.IsPathFullyQualified(fullPath)
            || !string.Equals(Path.GetExtension(fullPath), ".json", StringComparison.OrdinalIgnoreCase)
            || File.Exists(fullPath))
        {
            throw new InvalidOperationException(
                "A new, absolute JSON session configuration path is required.");
        }

        var directory = Path.GetDirectoryName(fullPath)
            ?? throw new InvalidOperationException(
                "The session configuration directory is invalid.");
        Directory.CreateDirectory(directory);
        if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
        {
            throw new InvalidOperationException(
                "The session configuration directory cannot be a reparse point.");
        }

        var temporaryPath = Path.Combine(
            directory,
            $".{Path.GetFileName(fullPath)}.{Guid.NewGuid():N}.tmp");
        try
        {
            await using (var stream = new FileStream(
                temporaryPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                16 * 1024,
                FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await JsonSerializer.SerializeAsync(
                    stream,
                    document,
                    SerializerOptions,
                    cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }

            ApplyRestrictedAcl(temporaryPath, allowedChildSid);
            File.Move(temporaryPath, fullPath, overwrite: false);
            var hash = await CoreFileHash.Sha256Async(fullPath, cancellationToken)
                .ConfigureAwait(false);
            return new SessionConfigurationReceipt(fullPath, hash, purpose);
        }
        finally
        {
            if (File.Exists(temporaryPath))
            {
                File.Delete(temporaryPath);
            }
        }
    }

    public static async ValueTask<SessionConfigurationRestoreStatus> RestoreAsync(
        SessionConfigurationReceipt receipt,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        if (!Path.IsPathFullyQualified(receipt.Path)
            || !CoreFileHash.IsSha256(receipt.AppliedSha256))
        {
            throw new ArgumentException(
                "The session configuration receipt is invalid.",
                nameof(receipt));
        }

        if (!File.Exists(receipt.Path))
        {
            return SessionConfigurationRestoreStatus.AlreadyAbsent;
        }

        if ((File.GetAttributes(receipt.Path) & FileAttributes.ReparsePoint) != 0)
        {
            return SessionConfigurationRestoreStatus.ExternalModificationConflict;
        }

        var current = await CoreFileHash.Sha256Async(receipt.Path, cancellationToken)
            .ConfigureAwait(false);
        if (!CoreFileHash.Equals(current, receipt.AppliedSha256))
        {
            return SessionConfigurationRestoreStatus.ExternalModificationConflict;
        }

        File.Delete(receipt.Path);
        return SessionConfigurationRestoreStatus.Removed;
    }

    private static void ApplyRestrictedAcl(
        string path,
        SecurityIdentifier allowedChildSid)
    {
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            system,
            FileSystemRights.FullControl,
            AccessControlType.Allow));
        if (!allowedChildSid.Equals(system))
        {
            security.AddAccessRule(new FileSystemAccessRule(
                allowedChildSid,
                FileSystemRights.Read,
                AccessControlType.Allow));
        }

        FileSystemAclExtensions.SetAccessControl(new FileInfo(path), security);
    }
}
