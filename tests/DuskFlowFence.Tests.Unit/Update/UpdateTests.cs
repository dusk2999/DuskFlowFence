using System.Net;
using System.Security.Cryptography;
using System.Text;
using DuskFlowFence.Update;

namespace DuskFlowFence.Tests.Unit.Update;

[TestClass]
public sealed class UpdateTests
{
    [TestMethod]
    public async Task LatestStableReleaseRequiresUserConfirmationAndIsNeverForced()
    {
        var json = """
            {
              "tag_name":"v1.2.3",
              "name":"DuskFlowFence 1.2.3",
              "body":"安全更新",
              "html_url":"https://github.com/example/duskflowfence/releases/tag/v1.2.3",
              "draft":false,
              "prerelease":false,
              "published_at":"2026-07-13T00:00:00Z",
              "assets":[{
                "name":"DuskFlowFence-Setup-x64.exe",
                "state":"uploaded",
                "size":4,
                "digest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "browser_download_url":"https://github.com/example/duskflowfence/releases/download/v1.2.3/DuskFlowFence-Setup-x64.exe"
              }]
            }
            """;
        using var http = new HttpClient(new StubHandler(_ => Json(json)));
        var client = new GitHubReleaseClient(http);

        var result = await client.CheckAsync(
            new GitHubReleaseFeed("example", "duskflowfence", "DuskFlowFence-Setup-x64.exe"),
            new Version(1, 0, 0));

        Assert.AreEqual(UpdateAvailability.Available, result.Availability);
        Assert.IsTrue(result.RequiresUserConfirmation);
        Assert.AreEqual(
            UpdateConsentPolicy.UserConfirmationRequired,
            result.ConsentPolicy);
        Assert.AreEqual(new Version(1, 2, 3), result.Release!.Version);
        Assert.DoesNotContain(result.Release.Sha256, result.Release.ToString(), StringComparison.Ordinal);
    }

    [TestMethod]
    public async Task ReleaseWithoutDigestOrWithPrereleaseFailsClosed()
    {
        var json = """
            {
              "tag_name":"v1.2.3-beta.1",
              "name":"beta",
              "html_url":"https://github.com/example/duskflowfence/releases/tag/v1.2.3-beta.1",
              "draft":false,
              "prerelease":true,
              "published_at":"2026-07-13T00:00:00Z",
              "assets":[]
            }
            """;
        using var http = new HttpClient(new StubHandler(_ => Json(json)));
        var client = new GitHubReleaseClient(http);

        await Assert.ThrowsExactlyAsync<UpdateFeedException>(async () =>
        {
            _ = await client.CheckAsync(
                new GitHubReleaseFeed("example", "duskflowfence", "DuskFlowFence-Setup-x64.exe"),
                new Version(1, 0, 0));
        });
    }

    [TestMethod]
    public async Task DownloaderVerifiesSizeAndHashBeforePublishingFile()
    {
        var payload = "safe"u8.ToArray();
        var release = CreateRelease(payload);
        using var http = new HttpClient(new StubHandler(request =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(payload),
                RequestMessage = request,
            };
            response.Content.Headers.ContentLength = payload.Length;
            return response;
        }));
        var directory = Path.Combine(Path.GetTempPath(), $"DuskFlowFence-Update-{Guid.NewGuid():N}");
        try
        {
            var downloader = new VerifiedUpdateDownloader(http);
            var path = await downloader.DownloadAsync(release, directory);
            CollectionAssert.AreEqual(payload, await File.ReadAllBytesAsync(path));
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [TestMethod]
    public async Task DownloaderDeletesPartialFileOnHashMismatch()
    {
        var payload = "unsafe"u8.ToArray();
        var release = CreateRelease(payload) with { Sha256 = new string('0', 64) };
        using var http = new HttpClient(new StubHandler(request => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(payload),
            RequestMessage = request,
        }));
        var directory = Path.Combine(Path.GetTempPath(), $"DuskFlowFence-Update-{Guid.NewGuid():N}");
        try
        {
            var downloader = new VerifiedUpdateDownloader(http);
            await Assert.ThrowsExactlyAsync<UpdateVerificationException>(async () =>
            {
                _ = await downloader.DownloadAsync(release, directory);
            });
            Assert.IsFalse(File.Exists(Path.Combine(directory, release.AssetName)));
            Assert.IsEmpty(Directory.GetFiles(directory));
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [TestMethod]
    public async Task InstallerInspectionRechecksExactNameSizeAndHash()
    {
        var payload = "verified-installer"u8.ToArray();
        var release = CreateRelease(payload);
        var directory = Path.Combine(
            Path.GetTempPath(),
            $"DuskFlowFence-UpdateInspect-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, release.AssetName);
        try
        {
            await File.WriteAllBytesAsync(path, payload);
            var verified = await VerifiedUpdatePackageInspector.InspectAsync(
                release,
                path);
            Assert.IsTrue(verified.IsVerified, verified.ReasonCode);

            await File.WriteAllTextAsync(path, "changed-after-download");
            var changed = await VerifiedUpdatePackageInspector.InspectAsync(
                release,
                path);
            Assert.IsFalse(changed.IsVerified);
            Assert.AreEqual("update.package-size-mismatch", changed.ReasonCode);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [TestMethod]
    public async Task VerifiedPackageLeasePinsFileAndAncestorPathUntilLaunchBoundary()
    {
        var payload = "verified installer payload"u8.ToArray();
        var release = CreateRelease(payload);
        var directory = Path.Combine(
            Path.GetTempPath(),
            $"DuskFlowFence-UpdateLease-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        var packagePath = Path.Combine(directory, release.AssetName);
        try
        {
            await File.WriteAllBytesAsync(packagePath, payload);

            var inspection = await VerifiedUpdatePackageInspector.OpenVerifiedAsync(
                release,
                packagePath);
            Assert.IsTrue(inspection.IsVerified, inspection.ReasonCode);
            Assert.IsNotNull(inspection.Lease);

            using (inspection.Lease)
            {
                Assert.ThrowsExactly<IOException>(() =>
                    File.Open(
                        packagePath,
                        FileMode.Open,
                        FileAccess.Write,
                        FileShare.ReadWrite | FileShare.Delete).Dispose());
                Assert.ThrowsExactly<IOException>(() => File.Delete(packagePath));
                Assert.ThrowsExactly<IOException>(() => Directory.Move(
                    directory,
                    directory + ".replaced"));
            }

            File.Delete(packagePath);
            Assert.IsFalse(File.Exists(packagePath));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private static UpdateRelease CreateRelease(byte[] payload)
    {
        return new UpdateRelease(
            new Version(1, 2, 3),
            "v1.2.3",
            "DuskFlowFence 1.2.3",
            string.Empty,
            new Uri("https://github.com/example/duskflowfence/releases/tag/v1.2.3"),
            new Uri("https://github.com/example/duskflowfence/releases/download/v1.2.3/DuskFlowFence-Setup-x64.exe"),
            "DuskFlowFence-Setup-x64.exe",
            payload.Length,
            Convert.ToHexString(SHA256.HashData(payload)),
            DateTimeOffset.UtcNow);
    }

    private static HttpResponseMessage Json(string value)
    {
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(value, Encoding.UTF8, "application/json"),
        };
    }

    private sealed class StubHandler(
        Func<HttpRequestMessage, HttpResponseMessage> responseFactory) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            return Task.FromResult(responseFactory(request));
        }
    }
}
