using DuskFlowFence.App;

namespace DuskFlowFence.Tests.Unit.Update;

[TestClass]
public sealed class AppUpdateAuthenticodeTests
{
    private const string ExpectedPin =
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F";

    [TestMethod]
    public void UnsignedPackageFailsWindowsTrustValidation()
    {
        var directory = Path.Combine(
            Path.GetTempPath(),
            $"DuskFlowFence-UnsignedUpdate-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "DuskFlowFence-Setup-x64.exe");
        try
        {
            File.WriteAllText(path, "not a signed portable executable");

            var result = new UpdatePackageAuthenticodeVerifier().Verify(
                path,
                ExpectedPin);

            Assert.IsFalse(result.IsVerified);
            Assert.AreEqual("update.signature-untrusted", result.ReasonCode);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [TestMethod]
    public void TrustedPackageFromDifferentSignerFailsPinComparison()
    {
        var otherSignerPin = new string('A', 64);
        var verifier = new UpdatePackageAuthenticodeVerifier(
            new StubTrustSource(new(
                true,
                "update.signature-trusted",
                otherSignerPin)));

        var result = verifier.Verify(
            Path.GetFullPath("DuskFlowFence-Setup-x64.exe"),
            ExpectedPin);

        Assert.IsFalse(result.IsVerified);
        Assert.AreEqual("update.signer-pin-mismatch", result.ReasonCode);
        Assert.AreEqual(otherSignerPin, result.ActualSignerSpkiSha256);
    }

    [TestMethod]
    public void MatchingTrustedSignerIsAccepted()
    {
        var verifier = new UpdatePackageAuthenticodeVerifier(
            new StubTrustSource(new(
                true,
                "update.signature-trusted",
                ExpectedPin.ToLowerInvariant())));

        var result = verifier.Verify(
            Path.GetFullPath("DuskFlowFence-Setup-x64.exe"),
            ExpectedPin);

        Assert.IsTrue(result.IsVerified, result.ReasonCode);
        Assert.AreEqual("update.authenticode-verified", result.ReasonCode);
        Assert.AreEqual(ExpectedPin, result.ActualSignerSpkiSha256);
    }

    [TestMethod]
    public void MissingOrPartialMetadataDisablesUpdates()
    {
        var missing = AppUpdateConfiguration.TryRead(
            new Dictionary<string, string>(StringComparer.Ordinal));
        var partialMetadata = CreateMetadata();
        partialMetadata[AppUpdateConfiguration.SignerSpkiMetadataKey] = string.Empty;
        var partial = AppUpdateConfiguration.TryRead(partialMetadata);

        Assert.IsNull(missing);
        Assert.IsNull(partial);
    }

    [TestMethod]
    public void LocalValidationAppAssemblyHasUpdatesDisabled()
    {
        var configuration = AppUpdateConfiguration.TryRead(
            typeof(AppUpdateService).Assembly);

        Assert.IsNull(
            configuration,
            "A normal/local-validation compilation must not contain formal update metadata.");
    }

    [TestMethod]
    public void CompleteFormalMetadataEnablesPinnedFeed()
    {
        var configuration = AppUpdateConfiguration.TryRead(CreateMetadata());

        Assert.IsNotNull(configuration);
        Assert.AreEqual("example", configuration.Feed.RepositoryOwner);
        Assert.AreEqual("duskflowfence", configuration.Feed.RepositoryName);
        Assert.AreEqual(
            "DuskFlowFence-Setup-x64.exe",
            configuration.Feed.WindowsX64AssetName);
        Assert.AreEqual(ExpectedPin, configuration.SignerSpkiSha256);
    }

    private static Dictionary<string, string> CreateMetadata() => new(
        StringComparer.Ordinal)
    {
        [AppUpdateConfiguration.EnabledMetadataKey] = "true",
        [AppUpdateConfiguration.OwnerMetadataKey] = "example",
        [AppUpdateConfiguration.RepositoryMetadataKey] = "duskflowfence",
        [AppUpdateConfiguration.AssetMetadataKey] =
            "DuskFlowFence-Setup-x64.exe",
        [AppUpdateConfiguration.SignerSpkiMetadataKey] = ExpectedPin,
    };

    private sealed class StubTrustSource(
        UpdatePackageAuthenticodeInspection result) : IUpdatePackageTrustSource
    {
        public UpdatePackageAuthenticodeInspection VerifyTrustAndReadSigner(
            string packagePath)
        {
            return result;
        }
    }
}
