using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using DuskFlowFence.CoreShim;
using DuskFlowFence.V2rayN.Abstractions.Supervision;
using DuskFlowFence.V2rayN.V7.Supervision;

namespace DuskFlowFence.Tests.Integration.CoreShim;

[TestClass]
[SupportedOSPlatform("windows")]
public sealed class AdjacentCoreShimSessionTests
{
    [TestMethod]
    public async Task RestrictedAdjacentSessionRoundTripsAndRestoresOnlyItsOwnFile()
    {
        using var files = SessionFiles.Create();
        using var original = CoreShimSessionSettings.CreateFresh(73, SupervisedCoreKind.Xray);
        var originalKey = (byte[])original.SessionKey.Clone();

        var receipt = await CoreShimSessionFileWriter.CreateAsync(
            files.ShimPath,
            original,
            files.CurrentUser,
            CancellationToken.None).ConfigureAwait(false);

        Assert.AreEqual(AdjacentCoreShimSession.GetPath(files.ShimPath), receipt.Path);
        using var loaded = await AdjacentCoreShimSession.LoadAsync(
            files.ShimPath,
            CancellationToken.None).ConfigureAwait(false);
        Assert.AreEqual(original.PipeName, loaded.PipeName);
        Assert.AreEqual(original.Generation, loaded.Generation);
        Assert.AreEqual(original.V2rayNVersion, loaded.V2rayNVersion);
        Assert.AreEqual(original.CoreKind, loaded.CoreKind);
        CollectionAssert.AreEqual(originalKey, loaded.SessionKey);

        var serialized = await File.ReadAllTextAsync(receipt.Path).ConfigureAwait(false);
        var document = JsonSerializer.Deserialize<CoreShimSessionFileDocument>(serialized)
            ?? throw new AssertFailedException("The session document could not be deserialized.");
        var diagnosticText = document.ToString();
        Assert.DoesNotContain(Convert.ToBase64String(originalKey), diagnosticText);
        Assert.DoesNotContain(original.PipeName, diagnosticText);

        var status = await CoreShimSessionFileWriter.RestoreAsync(
            receipt,
            CancellationToken.None).ConfigureAwait(false);
        Assert.AreEqual(CoreShimSessionFileRestoreStatus.Removed, status);
        Assert.IsFalse(File.Exists(receipt.Path));
    }

    [TestMethod]
    public async Task RestoreRefusesToDeleteExternallyReplacedSessionFile()
    {
        using var files = SessionFiles.Create();
        using var session = CoreShimSessionSettings.CreateFresh(74, SupervisedCoreKind.SingBox);
        var receipt = await CoreShimSessionFileWriter.CreateAsync(
            files.ShimPath,
            session,
            files.CurrentUser,
            CancellationToken.None).ConfigureAwait(false);

        File.Delete(receipt.Path);
        await File.WriteAllTextAsync(receipt.Path, "external-owner-data").ConfigureAwait(false);

        var status = await CoreShimSessionFileWriter.RestoreAsync(
            receipt,
            CancellationToken.None).ConfigureAwait(false);
        Assert.AreEqual(CoreShimSessionFileRestoreStatus.ExternalModificationConflict, status);
        Assert.AreEqual("external-owner-data", await File.ReadAllTextAsync(receipt.Path).ConfigureAwait(false));
    }

    [TestMethod]
    public async Task CreateToAppliedPersistCrashLeavesDurablePreparedIdentityForRecovery()
    {
        using var files = SessionFiles.Create();
        using var session = CoreShimSessionSettings.CreateFresh(76, SupervisedCoreKind.Xray);
        var records = new List<CoreShimSessionFileJournalRecord>();
        var crash = new SimulatedCrashObserver();

        await Assert.ThrowsExactlyAsync<SimulatedProcessCrashException>(async () =>
            await CoreShimSessionFileTransaction.CreateAsync(
                files.ShimPath,
                session,
                files.CurrentUser,
                (record, _) =>
                {
                    records.Add(record);
                    return ValueTask.CompletedTask;
                },
                crash,
                CancellationToken.None));

        Assert.HasCount(1, records);
        var prepared = records[0];
        Assert.AreEqual(CoreShimSessionFileJournalStage.Prepared, prepared.Stage);
        Assert.IsNull(prepared.AppliedSha256);
        Assert.IsTrue(File.Exists(prepared.Path));
        Assert.AreEqual(
            prepared.ExpectedSha256,
            await CoreFileHash.Sha256Async(prepared.Path, CancellationToken.None));

        var recovered = await CoreShimSessionFileWriter.RestoreAsync(
            new CoreShimSessionFileReceipt(
                prepared.Path,
                prepared.ExpectedSha256,
                prepared.Generation),
            CancellationToken.None);
        Assert.AreEqual(CoreShimSessionFileRestoreStatus.Removed, recovered);
        Assert.IsFalse(File.Exists(prepared.Path));
    }

    [TestMethod]
    public async Task AppliedAppendFailurePerformsHashVerifiedCompensationAndKeepsPreparedRecord()
    {
        using var files = SessionFiles.Create();
        using var session = CoreShimSessionSettings.CreateFresh(77, SupervisedCoreKind.SingBox);
        var records = new List<CoreShimSessionFileJournalRecord>();
        var appendFailure = new IOException("simulated journal append failure");

        var observed = await Assert.ThrowsExactlyAsync<IOException>(async () =>
            await CoreShimSessionFileTransaction.CreateAsync(
                files.ShimPath,
                session,
                files.CurrentUser,
                (record, _) =>
                {
                    if (record.Stage == CoreShimSessionFileJournalStage.Applied)
                    {
                        return ValueTask.FromException(appendFailure);
                    }

                    records.Add(record);
                    return ValueTask.CompletedTask;
                },
                CancellationToken.None));

        Assert.AreSame(appendFailure, observed);
        Assert.HasCount(1, records);
        Assert.AreEqual(CoreShimSessionFileJournalStage.Prepared, records[0].Stage);
        Assert.IsFalse(File.Exists(records[0].Path));
    }

    [TestMethod]
    public async Task LoaderRejectsSessionFileReadableByUnexpectedIdentity()
    {
        using var files = SessionFiles.Create();
        using var session = CoreShimSessionSettings.CreateFresh(75, SupervisedCoreKind.Xray);
        var path = AdjacentCoreShimSession.GetPath(files.ShimPath);
        await File.WriteAllTextAsync(
            path,
            JsonSerializer.Serialize(CoreShimSessionFileDocument.FromSettings(session))).ConfigureAwait(false);

        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            files.CurrentUser,
            FileSystemRights.FullControl,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            system,
            FileSystemRights.FullControl,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            users,
            FileSystemRights.Read,
            AccessControlType.Allow));
        FileSystemAclExtensions.SetAccessControl(new FileInfo(path), security);

        var exception = await Assert.ThrowsAsync<CoreSupervisionException>(async () =>
            await AdjacentCoreShimSession.LoadAsync(
                files.ShimPath,
                CancellationToken.None).ConfigureAwait(false)).ConfigureAwait(false);
        Assert.AreEqual("session_file_acl", exception.ErrorCode);
    }

    private sealed class SessionFiles : IDisposable
    {
        private SessionFiles(string directory, SecurityIdentifier currentUser)
        {
            Directory = directory;
            CurrentUser = currentUser;
            ShimPath = Path.Combine(directory, "xray.exe");
        }

        public string Directory { get; }

        public string ShimPath { get; }

        public SecurityIdentifier CurrentUser { get; }

        public static SessionFiles Create()
        {
            var currentUser = WindowsIdentity.GetCurrent(TokenAccessLevels.Query).User
                ?? throw new AssertFailedException("The current Windows SID is unavailable.");
            var directory = Path.Combine(
                Path.GetTempPath(),
                "DuskFlowFence-CoreShimSessionTests",
                Guid.NewGuid().ToString("N"));
            System.IO.Directory.CreateDirectory(directory);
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

    private sealed class SimulatedCrashObserver : ICoreShimSessionFileTransactionObserver
    {
        public ValueTask OnCreatedBeforeAppliedJournalAsync(
            CoreShimSessionFileReceipt receipt,
            CancellationToken cancellationToken)
        {
            return ValueTask.FromException(new SimulatedProcessCrashException());
        }
    }

    private sealed class SimulatedProcessCrashException : Exception;
}
