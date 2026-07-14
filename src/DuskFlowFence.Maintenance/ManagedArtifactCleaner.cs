using System.Security.Cryptography;

namespace DuskFlowFence.Maintenance;

internal sealed record ManagedFileSnapshot(
    bool Exists,
    bool IsReparsePoint,
    string? Sha256);

internal interface IManagedFilePlatform
{
    ValueTask<ManagedFileSnapshot> InspectAsync(
        string path,
        CancellationToken cancellationToken = default);

    ValueTask DeleteAsync(
        string path,
        CancellationToken cancellationToken = default);
}

internal sealed class ManagedArtifactCleaner : IManagedArtifactCleaner
{
    private readonly string _programDataRoot;
    private readonly IManagedFilePlatform _files;

    internal ManagedArtifactCleaner(
        string programDataRoot,
        IManagedFilePlatform files)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(programDataRoot);
        if (!Path.IsPathFullyQualified(programDataRoot))
        {
            throw new ArgumentException(
                "ProgramData root must be absolute.",
                nameof(programDataRoot));
        }

        _programDataRoot = EnsureTrailingSeparator(Path.GetFullPath(programDataRoot));
        _files = files ?? throw new ArgumentNullException(nameof(files));
    }

    public async ValueTask<ComponentRecoveryResult> RestoreAsync(
        IReadOnlyCollection<ManagedHashArtifact> artifacts,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(artifacts);
        var findings = new List<MaintenanceFinding>();
        foreach (var artifact in artifacts)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!TryValidateManagedPath(artifact, out var fullPath, out var reason))
            {
                findings.Add(new MaintenanceFinding(
                    "artifact.path-not-owned",
                    MaintenanceFindingSeverity.Conflict,
                    reason,
                    artifact.Path));
                continue;
            }

            var snapshot = await _files.InspectAsync(fullPath, cancellationToken)
                .ConfigureAwait(false);
            if (!snapshot.Exists)
            {
                findings.Add(new MaintenanceFinding(
                    "artifact.already-absent",
                    MaintenanceFindingSeverity.Information,
                    "已记录的临时文件已不存在。",
                    fullPath));
                continue;
            }

            if (snapshot.IsReparsePoint
                || !Sha256Equals(snapshot.Sha256, artifact.AppliedSha256))
            {
                findings.Add(new MaintenanceFinding(
                    "artifact.external-modification",
                    MaintenanceFindingSeverity.Conflict,
                    "临时文件已被外部修改，已保留且未删除。",
                    fullPath));
                continue;
            }

            await _files.DeleteAsync(fullPath, cancellationToken).ConfigureAwait(false);
            var afterDelete = await _files.InspectAsync(fullPath, cancellationToken)
                .ConfigureAwait(false);
            findings.Add(afterDelete.Exists
                ? new MaintenanceFinding(
                    "artifact.delete-not-confirmed",
                    MaintenanceFindingSeverity.Failure,
                    "删除临时文件后仍能检测到该文件。",
                    fullPath)
                : new MaintenanceFinding(
                    "artifact.removed",
                    MaintenanceFindingSeverity.Information,
                    "已删除哈希匹配的 DuskFlowFence 临时文件。",
                    fullPath));
        }

        return new ComponentRecoveryResult([.. findings]);
    }

    private bool TryValidateManagedPath(
        ManagedHashArtifact artifact,
        out string fullPath,
        out string reason)
    {
        fullPath = artifact.Path;
        reason = "记录的文件不属于 DuskFlowFence 可清理范围。";
        if (string.IsNullOrWhiteSpace(artifact.Path)
            || !Path.IsPathFullyQualified(artifact.Path)
            || !IsSha256(artifact.AppliedSha256))
        {
            return false;
        }

        fullPath = Path.GetFullPath(artifact.Path);
        var root = Path.GetPathRoot(fullPath) ?? string.Empty;
        if (fullPath.AsSpan(root.Length).Contains(':'))
        {
            return false;
        }

        var fileName = Path.GetFileName(fullPath);
        if (IsV2rayNPersistentFile(fileName))
        {
            reason = "该路径可能是 v2rayN 持久配置、订阅或数据库，拒绝读取和删除。";
            return false;
        }

        if (artifact.Kind == ManagedArtifactKind.CoreShimSessionFile)
        {
            return fileName.EndsWith(
                ".duskflowfence-session.json",
                StringComparison.OrdinalIgnoreCase);
        }

        if (!IsUnderRoot(fullPath, _programDataRoot)
            || !string.Equals(Path.GetExtension(fileName), ".json", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return artifact.Kind switch
        {
            ManagedArtifactKind.DnsBrokerSessionConfiguration =>
                fileName.StartsWith("session-", StringComparison.OrdinalIgnoreCase)
                && fileName.EndsWith("-dns.json", StringComparison.OrdinalIgnoreCase),
            ManagedArtifactKind.DirectRelaySessionConfiguration =>
                fileName.StartsWith("session-", StringComparison.OrdinalIgnoreCase)
                && fileName.EndsWith("-relay.json", StringComparison.OrdinalIgnoreCase),
            ManagedArtifactKind.V2rayNPatchedRuntimeConfiguration =>
                fileName.StartsWith("core-", StringComparison.OrdinalIgnoreCase),
            _ => false,
        };
    }

    private static bool IsV2rayNPersistentFile(string fileName)
    {
        var extension = Path.GetExtension(fileName);
        return fileName.Equals("guiNConfig.json", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("config.json", StringComparison.OrdinalIgnoreCase)
            || fileName.Contains("subscription", StringComparison.OrdinalIgnoreCase)
            || fileName.Contains("subscribe", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".db", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".sqlite", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".sqlite3", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsUnderRoot(string path, string root)
    {
        return path.StartsWith(root, StringComparison.OrdinalIgnoreCase);
    }

    private static string EnsureTrailingSeparator(string path)
    {
        return Path.EndsInDirectorySeparator(path)
            ? path
            : path + Path.DirectorySeparatorChar;
    }

    private static bool IsSha256(string value)
    {
        return value.Length == SHA256.HashSizeInBytes * 2
            && value.All(static character => character is >= '0' and <= '9'
                or >= 'a' and <= 'f'
                or >= 'A' and <= 'F');
    }

    private static bool Sha256Equals(string? first, string second)
    {
        return first is not null
            && string.Equals(first, second, StringComparison.OrdinalIgnoreCase);
    }
}

internal sealed class WindowsManagedFilePlatform : IManagedFilePlatform
{
    public async ValueTask<ManagedFileSnapshot> InspectAsync(
        string path,
        CancellationToken cancellationToken = default)
    {
        FileAttributes attributes;
        try
        {
            attributes = File.GetAttributes(path);
        }
        catch (FileNotFoundException)
        {
            return new ManagedFileSnapshot(false, false, null);
        }
        catch (DirectoryNotFoundException)
        {
            return new ManagedFileSnapshot(false, false, null);
        }

        if ((attributes & FileAttributes.ReparsePoint) != 0)
        {
            return new ManagedFileSnapshot(true, true, null);
        }

        await using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            64 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        var hash = await SHA256.HashDataAsync(stream, cancellationToken)
            .ConfigureAwait(false);
        return new ManagedFileSnapshot(true, false, Convert.ToHexString(hash));
    }

    public ValueTask DeleteAsync(
        string path,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        File.Delete(path);
        return ValueTask.CompletedTask;
    }
}
