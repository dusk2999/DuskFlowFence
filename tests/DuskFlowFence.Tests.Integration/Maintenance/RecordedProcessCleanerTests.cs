using DuskFlowFence.Maintenance;

namespace DuskFlowFence.Tests.Integration.Maintenance;

[TestClass]
public sealed class RecordedProcessCleanerTests
{
    private const string ImageHash =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private static readonly DateTimeOffset StartedAt = new(
        2026,
        7,
        13,
        1,
        2,
        3,
        TimeSpan.Zero);

    [TestMethod]
    public async Task TerminatesOnlyExactRecordedIdentityInsideInstallationRoot()
    {
        var root = Path.GetFullPath(@"C:\Program Files\DuskFlowFence");
        var path = Path.Combine(root, "DuskFlowFence.DnsBroker.exe");
        var platform = new FakeProcesses
        {
            Snapshot = new RunningProcessSnapshot(true, path, StartedAt),
            Hash = ImageHash,
        };
        var cleaner = new RecordedProcessCleaner(root, platform);

        var result = await cleaner.RestoreAsync(
        [
            new RecordedProcessIdentity(
                1234,
                RecordedProcessKind.DnsBroker,
                path,
                ImageHash,
                StartedAt),
        ]);

        Assert.IsFalse(result.HasConflict);
        Assert.HasCount(1, platform.Terminated);
        Assert.AreEqual(1234, platform.Terminated[0]);
    }

    [TestMethod]
    public async Task PidReuseOrPathOutsideInstallIsPreserved()
    {
        var root = Path.GetFullPath(@"C:\Program Files\DuskFlowFence");
        var expected = Path.Combine(root, "DuskFlowFence.DirectRelay.exe");
        var platform = new FakeProcesses
        {
            Snapshot = new RunningProcessSnapshot(
                true,
                @"C:\Windows\System32\notepad.exe",
                StartedAt),
            Hash = ImageHash,
        };
        var cleaner = new RecordedProcessCleaner(root, platform);

        var result = await cleaner.RestoreAsync(
        [
            new RecordedProcessIdentity(
                4321,
                RecordedProcessKind.DirectRelay,
                expected,
                ImageHash,
                StartedAt),
        ]);

        Assert.IsTrue(result.HasConflict);
        Assert.IsEmpty(platform.HashReads);
        Assert.IsEmpty(platform.Terminated);
    }

    [TestMethod]
    public async Task KillFailurePropagatesWithoutReportingProcessClean()
    {
        var root = Path.GetFullPath(@"C:\Program Files\DuskFlowFence");
        var path = Path.Combine(root, "DuskFlowFence.DnsBroker.exe");
        var failure = new InvalidOperationException("simulated kill failure");
        var platform = new FakeProcesses
        {
            Snapshot = new RunningProcessSnapshot(true, path, StartedAt),
            Hash = ImageHash,
            TerminationFailure = failure,
        };
        var cleaner = new RecordedProcessCleaner(root, platform);

        var observed = await Assert.ThrowsExactlyAsync<InvalidOperationException>(async () =>
            await cleaner.RestoreAsync(
            [
                new RecordedProcessIdentity(
                    9876,
                    RecordedProcessKind.DnsBroker,
                    path,
                    ImageHash,
                    StartedAt),
            ]));

        Assert.AreSame(failure, observed);
        Assert.IsEmpty(platform.Terminated);
    }

    [TestMethod]
    public async Task WaitTimeoutPropagatesWithoutReportingProcessClean()
    {
        var root = Path.GetFullPath(@"C:\Program Files\DuskFlowFence");
        var path = Path.Combine(root, "DuskFlowFence.DirectRelay.exe");
        var failure = new TimeoutException("simulated timeout");
        var platform = new FakeProcesses
        {
            Snapshot = new RunningProcessSnapshot(true, path, StartedAt),
            Hash = ImageHash,
            TerminationFailure = failure,
        };
        var cleaner = new RecordedProcessCleaner(root, platform);

        var observed = await Assert.ThrowsExactlyAsync<TimeoutException>(async () =>
            await cleaner.RestoreAsync(
            [
                new RecordedProcessIdentity(
                    6789,
                    RecordedProcessKind.DirectRelay,
                    path,
                    ImageHash,
                    StartedAt),
            ]));

        Assert.AreSame(failure, observed);
        Assert.IsEmpty(platform.Terminated);
    }

    private sealed class FakeProcesses : IRecordedProcessPlatform
    {
        internal required RunningProcessSnapshot Snapshot { get; init; }

        internal required string Hash { get; init; }

        internal Exception? TerminationFailure { get; init; }

        internal List<string> HashReads { get; } = [];

        internal List<int> Terminated { get; } = [];

        public ValueTask<RunningProcessSnapshot> InspectAsync(
            int processId,
            CancellationToken cancellationToken = default)
        {
            return ValueTask.FromResult(
                Terminated.Contains(processId)
                    ? new RunningProcessSnapshot(false, null, null)
                    : Snapshot);
        }

        public ValueTask<string> ComputeSha256Async(
            string path,
            CancellationToken cancellationToken = default)
        {
            HashReads.Add(path);
            return ValueTask.FromResult(Hash);
        }

        public ValueTask<bool> TerminateAndWaitIfIdentityMatchesAsync(
            int processId,
            string expectedExecutablePath,
            string expectedExecutableSha256,
            DateTimeOffset expectedStartedAtUtc,
            TimeSpan timeout,
            CancellationToken cancellationToken = default)
        {
            if (TerminationFailure is not null)
            {
                return ValueTask.FromException<bool>(TerminationFailure);
            }

            Terminated.Add(processId);
            return ValueTask.FromResult(true);
        }
    }
}
