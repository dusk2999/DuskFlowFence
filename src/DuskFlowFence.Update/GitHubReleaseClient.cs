using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DuskFlowFence.Update;

public sealed class UpdateFeedException : Exception
{
    public UpdateFeedException(string message)
        : base(message)
    {
    }

    public UpdateFeedException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

public sealed class GitHubReleaseClient
{
    private const long MaximumAssetBytes = 512L * 1024 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip,
    };
    private readonly HttpClient _httpClient;

    public GitHubReleaseClient(HttpClient httpClient)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
    }

    public async ValueTask<UpdateCheckResult> CheckAsync(
        GitHubReleaseFeed feed,
        Version currentVersion,
        CancellationToken cancellationToken = default)
    {
        ValidateFeed(feed);
        ArgumentNullException.ThrowIfNull(currentVersion);

        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            feed.LatestReleaseApiUri);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(
            "application/vnd.github+json"));
        request.Headers.UserAgent.Add(new ProductInfoHeaderValue(
            "DuskFlowFence",
            currentVersion.ToString()));
        request.Headers.Add("X-GitHub-Api-Version", "2026-03-10");

        using var response = await _httpClient.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new UpdateFeedException(
                $"GitHub Releases returned HTTP {(int)response.StatusCode}.");
        }

        GitHubReleaseDto dto;
        try
        {
            await using var stream = await response.Content.ReadAsStreamAsync(
                cancellationToken).ConfigureAwait(false);
            dto = await JsonSerializer.DeserializeAsync<GitHubReleaseDto>(
                stream,
                JsonOptions,
                cancellationToken).ConfigureAwait(false)
                ?? throw new UpdateFeedException("The release response is empty.");
        }
        catch (JsonException exception)
        {
            throw new UpdateFeedException("The release response is invalid.", exception);
        }

        var release = ParseRelease(dto, feed.WindowsX64AssetName);
        return release.Version > currentVersion
            ? new UpdateCheckResult(UpdateAvailability.Available, currentVersion, release)
            : new UpdateCheckResult(UpdateAvailability.NotAvailable, currentVersion, null);
    }

    private static UpdateRelease ParseRelease(
        GitHubReleaseDto dto,
        string requiredAssetName)
    {
        if (dto.Draft
            || dto.Prerelease
            || string.IsNullOrWhiteSpace(dto.TagName)
            || !TryParseStableVersion(dto.TagName, out var version)
            || !TryCreateTrustedUri(dto.HtmlUrl, "github.com", out var releasePage)
            || dto.PublishedAt == default)
        {
            throw new UpdateFeedException("The latest release metadata is not a stable release.");
        }

        var matching = dto.Assets?
            .Where(asset => string.Equals(
                asset.Name,
                requiredAssetName,
                StringComparison.Ordinal))
            .ToArray() ?? [];
        if (matching.Length != 1)
        {
            throw new UpdateFeedException(
                "The release does not contain exactly one expected Windows x64 asset.");
        }

        var asset = matching[0];
        if (asset.State != "uploaded"
            || asset.Size is <= 0 or > MaximumAssetBytes
            || !TryParseSha256(asset.Digest, out var sha256)
            || !TryCreateTrustedUri(
                asset.BrowserDownloadUrl,
                "github.com",
                out var downloadUri))
        {
            throw new UpdateFeedException("The update asset metadata is invalid.");
        }

        return new UpdateRelease(
            version,
            dto.TagName,
            string.IsNullOrWhiteSpace(dto.Name) ? dto.TagName : dto.Name,
            dto.Body ?? string.Empty,
            releasePage,
            downloadUri,
            asset.Name,
            asset.Size,
            sha256,
            dto.PublishedAt);
    }

    private static bool TryParseStableVersion(string tagName, out Version version)
    {
        version = new Version();
        var value = tagName.StartsWith('v') ? tagName[1..] : tagName;
        if (value.Contains('-', StringComparison.Ordinal)
            || value.Contains('+', StringComparison.Ordinal)
            || !Version.TryParse(value, out var parsed)
            || parsed.Major < 0
            || parsed.Minor < 0)
        {
            return false;
        }

        version = parsed;
        return true;
    }

    private static bool TryParseSha256(string? digest, out string sha256)
    {
        sha256 = string.Empty;
        const string prefix = "sha256:";
        if (digest is null
            || !digest.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var value = digest[prefix.Length..];
        if (value.Length != 64 || !value.All(char.IsAsciiHexDigit))
        {
            return false;
        }

        sha256 = value.ToUpperInvariant();
        return true;
    }

    private static bool TryCreateTrustedUri(
        string? value,
        string expectedHost,
        out Uri uri)
    {
        uri = null!;
        if (!Uri.TryCreate(value, UriKind.Absolute, out var candidate)
            || candidate.Scheme != Uri.UriSchemeHttps
            || !string.Equals(candidate.Host, expectedHost, StringComparison.OrdinalIgnoreCase)
            || !string.IsNullOrEmpty(candidate.UserInfo))
        {
            return false;
        }

        uri = candidate;
        return true;
    }

    private static void ValidateFeed(GitHubReleaseFeed feed)
    {
        ArgumentNullException.ThrowIfNull(feed);
        if (!IsRepositoryPart(feed.RepositoryOwner)
            || !IsRepositoryPart(feed.RepositoryName)
            || string.IsNullOrWhiteSpace(feed.WindowsX64AssetName)
            || feed.WindowsX64AssetName.Length > 128
            || Path.GetFileName(feed.WindowsX64AssetName) != feed.WindowsX64AssetName)
        {
            throw new ArgumentException("The GitHub release feed is invalid.", nameof(feed));
        }
    }

    private static bool IsRepositoryPart(string value)
    {
        return !string.IsNullOrWhiteSpace(value)
            && value.Length <= 100
            && value.All(character => char.IsAsciiLetterOrDigit(character)
                || character is '-' or '_' or '.');
    }

    private sealed record GitHubReleaseDto
    {
        [JsonPropertyName("tag_name")]
        public string TagName { get; init; } = string.Empty;

        [JsonPropertyName("name")]
        public string? Name { get; init; }

        [JsonPropertyName("body")]
        public string? Body { get; init; }

        [JsonPropertyName("html_url")]
        public string? HtmlUrl { get; init; }

        [JsonPropertyName("draft")]
        public bool Draft { get; init; }

        [JsonPropertyName("prerelease")]
        public bool Prerelease { get; init; }

        [JsonPropertyName("published_at")]
        public DateTimeOffset PublishedAt { get; init; }

        [JsonPropertyName("assets")]
        public GitHubAssetDto[]? Assets { get; init; }
    }

    private sealed record GitHubAssetDto
    {
        [JsonPropertyName("name")]
        public string Name { get; init; } = string.Empty;

        [JsonPropertyName("state")]
        public string State { get; init; } = string.Empty;

        [JsonPropertyName("size")]
        public long Size { get; init; }

        [JsonPropertyName("digest")]
        public string? Digest { get; init; }

        [JsonPropertyName("browser_download_url")]
        public string? BrowserDownloadUrl { get; init; }
    }
}
