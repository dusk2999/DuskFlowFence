using DuskFlowFence.Maintenance;

namespace DuskFlowFence.Tests.Integration.Maintenance;

[TestClass]
public sealed class ManagedArtifactCleanerTests
{
    private const string AppliedHash =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string ChangedHash =
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    [TestMethod]
    public async Task DeletesOnlyCurrentEqualsAppliedAndTreatsAbsentAsRestored()
    {
        var root = Path.GetFullPath(@"C:\ProgramData\DuskFlowFence");
        var matching = Path.Combine(root, "sessions", "session-1-a-dns.json");
        var absent = Path.Combine(root, "sessions", "session-1-a-relay.json");
        var changed = Path.Combine(root, "sessions", "core-1-a.json");
        var files = new FakeFiles();
        files.Snapshots[matching] = new ManagedFileSnapshot(true, false, AppliedHash);
        files.Snapshots[absent] = new ManagedFileSnapshot(false, false, null);
        files.Snapshots[changed] = new ManagedFileSnapshot(true, false, ChangedHash);
        var cleaner = new ManagedArtifactCleaner(root, files);

        var result = await cleaner.RestoreAsync(
        [
            new ManagedHashArtifact(
                matching,
                AppliedHash,
                ManagedArtifactKind.DnsBrokerSessionConfiguration),
            new ManagedHashArtifact(
                absent,
                AppliedHash,
                ManagedArtifactKind.DirectRelaySessionConfiguration),
            new ManagedHashArtifact(
                changed,
                AppliedHash,
                ManagedArtifactKind.V2rayNPatchedRuntimeConfiguration),
        ]);

        CollectionAssert.AreEqual(new[] { matching }, files.Deleted);
        Assert.IsTrue(result.HasConflict);
        Assert.IsTrue(files.Snapshots[changed].Exists);
        Assert.IsTrue(result.Findings.Any(static finding =>
            finding.Code == "artifact.already-absent"));
    }

    [TestMethod]
    public async Task NeverReadsOrDeletesV2rayNPersistentPaths()
    {
        var root = Path.GetFullPath(@"C:\ProgramData\DuskFlowFence");
        var database = Path.GetFullPath(@"C:\Users\student\v2rayN\guiNConfig.json");
        var subscription = Path.GetFullPath(
            @"C:\Users\student\v2rayN\subscriptions.json");
        var files = new FakeFiles();
        var cleaner = new ManagedArtifactCleaner(root, files);

        var result = await cleaner.RestoreAsync(
        [
            new ManagedHashArtifact(
                database,
                AppliedHash,
                ManagedArtifactKind.V2rayNPatchedRuntimeConfiguration),
            new ManagedHashArtifact(
                subscription,
                AppliedHash,
                ManagedArtifactKind.V2rayNPatchedRuntimeConfiguration),
        ]);

        Assert.IsTrue(result.HasConflict);
        Assert.IsEmpty(files.Inspected);
        Assert.IsEmpty(files.Deleted);
    }

    [TestMethod]
    public async Task ChangedCoreShimSessionIsPreservedAsConflict()
    {
        var root = Path.GetFullPath(@"C:\ProgramData\DuskFlowFence");
        var session = Path.GetFullPath(
            @"C:\Users\student\v2rayN\bin\xray.exe.duskflowfence-session.json");
        var files = new FakeFiles();
        files.Snapshots[session] = new ManagedFileSnapshot(true, false, ChangedHash);
        var cleaner = new ManagedArtifactCleaner(root, files);

        var result = await cleaner.RestoreAsync(
        [
            new ManagedHashArtifact(
                session,
                AppliedHash,
                ManagedArtifactKind.CoreShimSessionFile),
        ]);

        Assert.IsTrue(result.HasConflict);
        CollectionAssert.Contains(files.Inspected, session);
        Assert.IsEmpty(files.Deleted);
        Assert.IsTrue(files.Snapshots[session].Exists);
    }

    private sealed class FakeFiles : IManagedFilePlatform
    {
        internal Dictionary<string, ManagedFileSnapshot> Snapshots { get; } =
            new(StringComparer.OrdinalIgnoreCase);

        internal List<string> Inspected { get; } = [];

        internal List<string> Deleted { get; } = [];

        public ValueTask<ManagedFileSnapshot> InspectAsync(
            string path,
            CancellationToken cancellationToken = default)
        {
            Inspected.Add(path);
            return ValueTask.FromResult(
                Snapshots.TryGetValue(path, out var snapshot)
                    ? snapshot
                    : new ManagedFileSnapshot(false, false, null));
        }

        public ValueTask DeleteAsync(
            string path,
            CancellationToken cancellationToken = default)
        {
            Deleted.Add(path);
            Snapshots[path] = new ManagedFileSnapshot(false, false, null);
            return ValueTask.CompletedTask;
        }
    }
}
