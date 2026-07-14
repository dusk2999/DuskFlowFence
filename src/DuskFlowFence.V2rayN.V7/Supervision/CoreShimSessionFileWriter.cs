using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using DuskFlowFence.V2rayN.Abstractions.Supervision;

namespace DuskFlowFence.V2rayN.V7.Supervision;

public sealed record CoreShimSessionFileReceipt(
    string Path,
    string AppliedSha256,
    long Generation);

internal sealed record CoreShimSessionFilePreparation(
    string Path,
    string ExpectedSha256,
    long Generation);

public enum CoreShimSessionFileJournalStage
{
    Prepared,
    Applied,
}

public sealed record CoreShimSessionFileJournalRecord(
    string Path,
    string ExpectedSha256,
    string? AppliedSha256,
    long Generation,
    CoreShimSessionFileJournalStage Stage);

public delegate ValueTask PersistCoreShimSessionFileJournalCallback(
    CoreShimSessionFileJournalRecord record,
    CancellationToken cancellationToken);

public enum CoreShimSessionFileRestoreStatus
{
    Removed,
    AlreadyAbsent,
    ExternalModificationConflict,
}

[SupportedOSPlatform("windows")]
public static class CoreShimSessionFileWriter
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
    };

    internal static async ValueTask<CoreShimSessionFileReceipt> CreateAsync(
        string shimExecutablePath,
        CoreShimSessionSettings settings,
        SecurityIdentifier allowedClientSid,
        CancellationToken cancellationToken)
    {
        var preparation = Prepare(shimExecutablePath, settings);
        return await CreateAsync(
            preparation,
            settings,
            allowedClientSid,
            cancellationToken).ConfigureAwait(false);
    }

    internal static CoreShimSessionFilePreparation Prepare(
        string shimExecutablePath,
        CoreShimSessionSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var path = CoreShimSessionFile.GetPath(shimExecutablePath);
        var contents = Serialize(settings);
        return new CoreShimSessionFilePreparation(
            path,
            Convert.ToHexString(SHA256.HashData(contents)),
            settings.Generation);
    }

    internal static async ValueTask<CoreShimSessionFileReceipt> CreateAsync(
        CoreShimSessionFilePreparation preparation,
        CoreShimSessionSettings settings,
        SecurityIdentifier allowedClientSid,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(preparation);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(allowedClientSid);
        var contents = Serialize(settings);
        var expectedHash = Convert.ToHexString(SHA256.HashData(contents));
        if (!Path.IsPathFullyQualified(preparation.Path)
            || preparation.Generation != settings.Generation
            || !CoreFileHash.IsSha256(preparation.ExpectedSha256)
            || !CoreFileHash.Equals(preparation.ExpectedSha256, expectedHash))
        {
            throw new ArgumentException(
                "The CoreShim session preparation does not match the session settings.",
                nameof(preparation));
        }

        var path = Path.GetFullPath(preparation.Path);
        if (File.Exists(path))
        {
            throw new CoreBinarySwapConflictException(
                "A CoreShim session file already exists and must be recovered first.");
        }

        var directory = Path.GetDirectoryName(path)
            ?? throw new CoreSupervisionException(
                "session_file_directory",
                "The CoreShim session directory is invalid.");
        if (!Directory.Exists(directory)
            || (File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
        {
            throw new CoreSupervisionException(
                "session_file_directory",
                "The CoreShim session directory is missing or is a reparse point.");
        }

        var temporaryPath = Path.Combine(
            directory,
            $".{Path.GetFileName(path)}.{Guid.NewGuid():N}.tmp");
        try
        {
            await using (var stream = new FileStream(
                temporaryPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                4096,
                FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await stream.WriteAsync(contents, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }

            ApplyRestrictedAcl(temporaryPath, allowedClientSid);
            File.Move(temporaryPath, path, overwrite: false);
            var hash = await CoreFileHash.Sha256Async(path, cancellationToken)
                .ConfigureAwait(false);
            if (!CoreFileHash.Equals(hash, preparation.ExpectedSha256))
            {
                throw new CoreBinarySwapConflictException(
                    "The created CoreShim session file does not match its durable preparation.");
            }

            return new CoreShimSessionFileReceipt(
                path,
                hash,
                settings.Generation);
        }
        finally
        {
            if (File.Exists(temporaryPath))
            {
                File.Delete(temporaryPath);
            }
        }
    }

    private static byte[] Serialize(CoreShimSessionSettings settings)
    {
        return JsonSerializer.SerializeToUtf8Bytes(
            CoreShimSessionFileDocument.FromSettings(settings),
            JsonOptions);
    }

    public static async ValueTask<CoreShimSessionFileRestoreStatus> RestoreAsync(
        CoreShimSessionFileReceipt receipt,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        if (!CoreFileHash.IsSha256(receipt.AppliedSha256)
            || !Path.IsPathFullyQualified(receipt.Path))
        {
            throw new ArgumentException(
                "The CoreShim session receipt is invalid.",
                nameof(receipt));
        }

        if (!File.Exists(receipt.Path))
        {
            return CoreShimSessionFileRestoreStatus.AlreadyAbsent;
        }

        if ((File.GetAttributes(receipt.Path) & FileAttributes.ReparsePoint) != 0)
        {
            return CoreShimSessionFileRestoreStatus.ExternalModificationConflict;
        }

        var currentHash = await CoreFileHash.Sha256Async(
            receipt.Path,
            cancellationToken).ConfigureAwait(false);
        if (!CoreFileHash.Equals(currentHash, receipt.AppliedSha256))
        {
            return CoreShimSessionFileRestoreStatus.ExternalModificationConflict;
        }

        File.Delete(receipt.Path);
        return CoreShimSessionFileRestoreStatus.Removed;
    }

    private static void ApplyRestrictedAcl(
        string path,
        SecurityIdentifier allowedClientSid)
    {
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            system,
            FileSystemRights.FullControl,
            AccessControlType.Allow));
        if (!allowedClientSid.Equals(system))
        {
            security.AddAccessRule(new FileSystemAccessRule(
                allowedClientSid,
                FileSystemRights.ReadAndExecute | FileSystemRights.Delete,
                AccessControlType.Allow));
        }

        FileSystemAclExtensions.SetAccessControl(new FileInfo(path), security);
    }
}
