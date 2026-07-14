namespace DuskFlowFence.Update;

public sealed record GitHubReleaseFeed(
    string RepositoryOwner,
    string RepositoryName,
    string WindowsX64AssetName)
{
    public Uri LatestReleaseApiUri => new(
        $"https://api.github.com/repos/{RepositoryOwner}/{RepositoryName}/releases/latest",
        UriKind.Absolute);
}

public sealed record UpdateRelease(
    Version Version,
    string TagName,
    string DisplayName,
    string ReleaseNotes,
    Uri ReleasePage,
    Uri AssetDownloadUri,
    string AssetName,
    long AssetSize,
    string Sha256,
    DateTimeOffset PublishedAt)
{
    public override string ToString()
    {
        return $"UpdateRelease {{ Version = {Version}, TagName = {TagName}, DisplayName = {DisplayName}, AssetName = {AssetName}, AssetSize = {AssetSize}, Sha256 = [REDACTED], PublishedAt = {PublishedAt} }}";
    }
}

public enum UpdateAvailability
{
    NotAvailable,
    Available,
}

public enum UpdateConsentPolicy
{
    NotApplicable,
    UserConfirmationRequired,
}

public sealed record UpdateCheckResult(
    UpdateAvailability Availability,
    Version CurrentVersion,
    UpdateRelease? Release)
{
    public bool RequiresUserConfirmation => Availability == UpdateAvailability.Available;

    public UpdateConsentPolicy ConsentPolicy => Availability == UpdateAvailability.Available
        ? UpdateConsentPolicy.UserConfirmationRequired
        : UpdateConsentPolicy.NotApplicable;
}
