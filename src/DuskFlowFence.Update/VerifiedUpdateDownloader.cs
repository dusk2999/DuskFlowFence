using System.Security.Cryptography;

namespace DuskFlowFence.Update;

public sealed class UpdateVerificationException : Exception
{
    public UpdateVerificationException(string message)
        : base(message)
    {
    }
}

public sealed class VerifiedUpdateDownloader
{
    private readonly HttpClient _httpClient;

    public VerifiedUpdateDownloader(HttpClient httpClient)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
    }

    public async ValueTask<string> DownloadAsync(
        UpdateRelease release,
        string destinationDirectory,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(release);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationDirectory);
        if (!Path.IsPathFullyQualified(destinationDirectory))
        {
            throw new ArgumentException(
                "The update destination must be absolute.",
                nameof(destinationDirectory));
        }

        Directory.CreateDirectory(destinationDirectory);
        var destinationDirectoryInfo = new DirectoryInfo(destinationDirectory);
        if ((destinationDirectoryInfo.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new UpdateVerificationException(
                "The update destination cannot be a reparse point.");
        }

        var destination = Path.Combine(destinationDirectory, release.AssetName);
        if (File.Exists(destination)
            && (File.GetAttributes(destination) & FileAttributes.ReparsePoint) != 0)
        {
            throw new UpdateVerificationException(
                "The existing update package is a reparse point.");
        }

        var temporary = Path.Combine(
            destinationDirectory,
            $".{release.AssetName}.{Guid.NewGuid():N}.download");
        try
        {
            using var response = await _httpClient.GetAsync(
                release.AssetDownloadUri,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            var finalUri = response.RequestMessage?.RequestUri;
            if (finalUri is null
                || finalUri.Scheme != Uri.UriSchemeHttps
                || !IsTrustedDownloadHost(finalUri.Host))
            {
                throw new UpdateVerificationException(
                    "The update download was redirected to an untrusted host.");
            }

            if (response.Content.Headers.ContentLength is long contentLength
                && contentLength != release.AssetSize)
            {
                throw new UpdateVerificationException(
                    "The update download size does not match the release metadata.");
            }

            await using var input = await response.Content.ReadAsStreamAsync(
                cancellationToken).ConfigureAwait(false);
            await using var output = new FileStream(
                temporary,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                64 * 1024,
                FileOptions.Asynchronous | FileOptions.WriteThrough);
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[64 * 1024];
            long total = 0;
            while (true)
            {
                var read = await input.ReadAsync(buffer, cancellationToken)
                    .ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                total = checked(total + read);
                if (total > release.AssetSize)
                {
                    throw new UpdateVerificationException(
                        "The update download exceeded the declared size.");
                }

                hash.AppendData(buffer, 0, read);
                await output.WriteAsync(buffer.AsMemory(0, read), cancellationToken)
                    .ConfigureAwait(false);
            }

            await output.FlushAsync(cancellationToken).ConfigureAwait(false);
            output.Flush(flushToDisk: true);
            var actualHash = Convert.ToHexString(hash.GetHashAndReset());
            if (total != release.AssetSize
                || !string.Equals(actualHash, release.Sha256, StringComparison.Ordinal))
            {
                throw new UpdateVerificationException(
                    "The update download failed its SHA-256 verification.");
            }

            await output.DisposeAsync().ConfigureAwait(false);
            File.Move(temporary, destination, overwrite: true);
            return destination;
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }
    }

    private static bool IsTrustedDownloadHost(string host)
    {
        return string.Equals(host, "github.com", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".githubusercontent.com", StringComparison.OrdinalIgnoreCase);
    }
}
