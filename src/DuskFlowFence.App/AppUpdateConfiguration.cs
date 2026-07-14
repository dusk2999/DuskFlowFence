using System.Reflection;
using System.Security.Cryptography;
using DuskFlowFence.Update;

namespace DuskFlowFence.App;

internal sealed record AppUpdateConfiguration(
    GitHubReleaseFeed Feed,
    string SignerSpkiSha256)
{
    internal const string EnabledMetadataKey = "DuskFlowFence.UpdateEnabled";
    internal const string OwnerMetadataKey = "DuskFlowFence.RepositoryOwner";
    internal const string RepositoryMetadataKey = "DuskFlowFence.RepositoryName";
    internal const string AssetMetadataKey = "DuskFlowFence.WindowsX64AssetName";
    internal const string SignerSpkiMetadataKey =
        "DuskFlowFence.UpdateSignerSpkiSha256";

    public static AppUpdateConfiguration? TryRead(Assembly? assembly)
    {
        if (assembly is null)
        {
            return null;
        }

        var metadata = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var item in assembly.GetCustomAttributes<AssemblyMetadataAttribute>())
        {
            if (string.IsNullOrWhiteSpace(item.Key)
                || string.IsNullOrWhiteSpace(item.Value)
                || !metadata.TryAdd(item.Key, item.Value.Trim()))
            {
                return null;
            }
        }

        return TryRead(metadata);
    }

    internal static AppUpdateConfiguration? TryRead(
        IReadOnlyDictionary<string, string> metadata)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        if (!metadata.TryGetValue(EnabledMetadataKey, out var enabled)
            || !string.Equals(enabled, "true", StringComparison.OrdinalIgnoreCase)
            || !metadata.TryGetValue(OwnerMetadataKey, out var owner)
            || !metadata.TryGetValue(RepositoryMetadataKey, out var repository)
            || !metadata.TryGetValue(AssetMetadataKey, out var asset)
            || !metadata.TryGetValue(SignerSpkiMetadataKey, out var signerSpki)
            || string.IsNullOrWhiteSpace(owner)
            || string.IsNullOrWhiteSpace(repository)
            || !string.Equals(
                asset,
                "DuskFlowFence-Setup-x64.exe",
                StringComparison.Ordinal)
            || !TryNormalizeSha256(signerSpki, out var normalizedSignerSpki))
        {
            return null;
        }

        return new(
            new GitHubReleaseFeed(owner.Trim(), repository.Trim(), asset),
            normalizedSignerSpki);
    }

    internal static bool TryNormalizeSha256(
        string? value,
        out string normalized)
    {
        normalized = string.Empty;
        if (value is null || value.Length != SHA256.HashSizeInBytes * 2)
        {
            return false;
        }

        byte[] decoded;
        try
        {
            decoded = Convert.FromHexString(value);
        }
        catch (FormatException)
        {
            return false;
        }

        if (decoded.Length != SHA256.HashSizeInBytes)
        {
            CryptographicOperations.ZeroMemory(decoded);
            return false;
        }

        normalized = Convert.ToHexString(decoded);
        CryptographicOperations.ZeroMemory(decoded);
        return true;
    }
}
