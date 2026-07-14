using System.Runtime.Versioning;
using System.Security.Principal;
using DuskFlowFence.Recovery;
using DuskFlowFence.Service.Runtime;
using DuskFlowFence.V2rayN.Abstractions.Supervision;
using DuskFlowFence.V2rayN.V7;
using DuskFlowFence.V2rayN.V7.Supervision;
using Microsoft.Extensions.Logging.Abstractions;

namespace DuskFlowFence.Tests.Integration.CoreShim;

[TestClass]
[SupportedOSPlatform("windows")]
public sealed class CoreShimSessionRecoveryTests
{
    [TestMethod]
    public async Task StartupRecoveryDeletesPreparedOrphanOnlyByExpectedHash()
    {
        using var files = SessionFiles.Create();
        using var settings = CoreShimSessionSettings.CreateFresh(
            101,
            SupervisedCoreKind.Xray);
        var preparation = CoreShimSessionFileWriter.Prepare(files.ShimPath, settings);
        _ = await CoreShimSessionFileWriter.CreateAsync(
            preparation,
            settings,
            files.CurrentUser,
            CancellationToken.None);
        var applied = AppliedProtectionState.Empty with
        {
            CoreShimSessionFile = new CoreShimSessionFileRecoveryState(
                preparation.Path,
                AppliedSha256: null,
                preparation.Generation)
            {
                Stage = CoreShimSessionFileRecoveryStage.Prepared,
                ExpectedSha256 = preparation.ExpectedSha256,
            },
        };
        await using var supervisor = CreateSupervisor();

        var result = await supervisor.RestoreAsync(
            applied,
            static (_, _) => throw new AssertFailedException(
                "Core swap persistence was not expected."));

        Assert.IsTrue(result.Restored);
        Assert.IsFalse(File.Exists(preparation.Path));
    }

    [TestMethod]
    public async Task StartupRecoveryPreservesExternallyChangedPreparedOrphanAsConflict()
    {
        using var files = SessionFiles.Create();
        using var settings = CoreShimSessionSettings.CreateFresh(
            102,
            SupervisedCoreKind.SingBox);
        var preparation = CoreShimSessionFileWriter.Prepare(files.ShimPath, settings);
        _ = await CoreShimSessionFileWriter.CreateAsync(
            preparation,
            settings,
            files.CurrentUser,
            CancellationToken.None);
        File.Delete(preparation.Path);
        await File.WriteAllTextAsync(preparation.Path, "third-party-change");
        var applied = AppliedProtectionState.Empty with
        {
            CoreShimSessionFile = new CoreShimSessionFileRecoveryState(
                preparation.Path,
                AppliedSha256: null,
                preparation.Generation)
            {
                Stage = CoreShimSessionFileRecoveryStage.Prepared,
                ExpectedSha256 = preparation.ExpectedSha256,
            },
        };
        await using var supervisor = CreateSupervisor();

        var result = await supervisor.RestoreAsync(
            applied,
            static (_, _) => throw new AssertFailedException(
                "Core swap persistence was not expected."));

        Assert.IsFalse(result.Restored);
        Assert.AreEqual("recovery.core-session-conflict", result.ReasonCode);
        Assert.AreEqual("third-party-change", await File.ReadAllTextAsync(preparation.Path));
    }

    [TestMethod]
    public async Task LegacyCoreSwapDerivesAdjacentSessionPathButNeverDeletesWithoutHash()
    {
        using var files = SessionFiles.Create();
        var sessionPath = CoreShimSessionFile.GetPath(files.ShimPath);
        await File.WriteAllTextAsync(sessionPath, "untracked-session");
        var hash = new string('A', 64);
        var applied = AppliedProtectionState.Empty with
        {
            CoreBinarySwap = new CoreBinarySwapRecoveryState(
                Guid.NewGuid(),
                "Xray",
                "7.23.4",
                files.ShimPath,
                files.ShimPath + ".backup.exe",
                hash,
                hash,
                "Installed",
                DateTimeOffset.UtcNow,
                hash),
        };
        await using var supervisor = CreateSupervisor();

        var result = await supervisor.RestoreAsync(
            applied,
            static (_, _) => throw new AssertFailedException(
                "Core swap persistence was not expected."));

        Assert.IsFalse(result.Restored);
        Assert.AreEqual("recovery.core-session-untracked-conflict", result.ReasonCode);
        Assert.AreEqual("untracked-session", await File.ReadAllTextAsync(sessionPath));
    }

    private static WindowsV2rayNCoreSupervisor CreateSupervisor() => new(
        new V2rayNV7ConfigAdapter(),
        NullLogger<WindowsV2rayNCoreSupervisor>.Instance);

    private sealed class SessionFiles : IDisposable
    {
        private SessionFiles(string directory, SecurityIdentifier currentUser)
        {
            Directory = directory;
            CurrentUser = currentUser;
            ShimPath = Path.Combine(directory, "xray.exe");
        }

        internal string Directory { get; }

        internal SecurityIdentifier CurrentUser { get; }

        internal string ShimPath { get; }

        internal static SessionFiles Create()
        {
            var currentUser = WindowsIdentity.GetCurrent(TokenAccessLevels.Query).User
                ?? throw new AssertFailedException("The current Windows SID is unavailable.");
            var directory = Path.Combine(
                Path.GetTempPath(),
                "DuskFlowFence-CoreShimRecoveryTests",
                Guid.NewGuid().ToString("N"));
            System.IO.Directory.CreateDirectory(directory);
            File.WriteAllBytes(Path.Combine(directory, "xray.exe"), "shim"u8.ToArray());
            return new SessionFiles(directory, currentUser);
        }

        public void Dispose()
        {
            try
            {
                System.IO.Directory.Delete(Directory, recursive: true);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }
}
