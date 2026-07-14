using DuskFlowFence.Maintenance;
using DuskFlowFence.Recovery;
using DuskFlowFence.Recovery.Windows;

namespace DuskFlowFence.Tests.Integration.Maintenance;

[TestClass]
public sealed class ServiceReadinessVerifierTests
{
    private const string Version = "1.2.3.4";
    private static readonly DateTimeOffset ProcessStart =
        new(2026, 7, 14, 0, 0, 0, TimeSpan.Zero);

    [TestMethod]
    public void AtomicMarkerRoundTripPreservesServiceIdentityEvidence()
    {
        var directory = Path.Combine(
            Path.GetTempPath(),
            $"DuskFlowFence-Readiness-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "service-readiness.json");
        try
        {
            var security = new RecordingMarkerSecurity();
            var store = new AtomicServiceReadinessMarkerStore(
                path,
                security,
                security);
            var expected = ReadyMarker(710);

            store.Publish(expected);
            var actual = store.Read();

            Assert.AreEqual(expected, actual);
            Assert.IsTrue(security.Protected);
            Assert.IsGreaterThanOrEqualTo(2, security.ValidationCount);
            store.Delete(expected.InstanceId);
            Assert.IsNull(store.Read());
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [TestMethod]
    public async Task CleanMarkerAndSameRunningPidMustRemainStable()
    {
        var platform = new FakeReadinessPlatform(ProcessStart)
        {
            Observation = Running(710),
            Marker = ReadyMarker(710),
        };
        var verifier = new ServiceReadinessVerifier(
            platform,
            TimeSpan.FromSeconds(3),
            TimeSpan.FromSeconds(1));

        await verifier.WaitAsync(Version, TimeSpan.FromSeconds(10));

        Assert.IsGreaterThanOrEqualTo(3, platform.DelayCount);
        Assert.IsGreaterThanOrEqualTo(
            ProcessStart + TimeSpan.FromSeconds(3),
            platform.UtcNow);
    }

    [TestMethod]
    public async Task PidChangeRestartsStableRunningWindow()
    {
        var platform = new FakeReadinessPlatform(ProcessStart);
        platform.Observe = () => platform.UtcNow < ProcessStart + TimeSpan.FromSeconds(2)
            ? Running(710)
            : Running(711, ProcessStart + TimeSpan.FromSeconds(2));
        platform.ReadMarker = () => platform.UtcNow < ProcessStart + TimeSpan.FromSeconds(2)
            ? ReadyMarker(710)
            : ReadyMarker(711, ProcessStart + TimeSpan.FromSeconds(2));
        var verifier = new ServiceReadinessVerifier(
            platform,
            TimeSpan.FromSeconds(3),
            TimeSpan.FromSeconds(1));

        await verifier.WaitAsync(Version, TimeSpan.FromSeconds(10));

        Assert.IsGreaterThanOrEqualTo(
            ProcessStart + TimeSpan.FromSeconds(5),
            platform.UtcNow);
    }

    [TestMethod]
    public async Task ReusedPidWithNewProcessStartRestartsStableRunningWindow()
    {
        var replacementStart = ProcessStart + TimeSpan.FromSeconds(2);
        var platform = new FakeReadinessPlatform(ProcessStart);
        platform.Observe = () => platform.UtcNow < replacementStart
            ? Running(710)
            : Running(710, replacementStart);
        platform.ReadMarker = () => platform.UtcNow < replacementStart
            ? ReadyMarker(710)
            : ReadyMarker(710, replacementStart) with
            {
                PublishedAtUtc = replacementStart,
            };
        var verifier = new ServiceReadinessVerifier(
            platform,
            TimeSpan.FromSeconds(3),
            TimeSpan.FromSeconds(1));

        await verifier.WaitAsync(Version, TimeSpan.FromSeconds(10));

        Assert.IsGreaterThanOrEqualTo(
            replacementStart + TimeSpan.FromSeconds(3),
            platform.UtcNow);
    }

    [TestMethod]
    public async Task OldMarkerAfterRecoveryFailureCannotPassForReusedPid()
    {
        var platform = new FakeReadinessPlatform(ProcessStart)
        {
            Observation = Running(710),
            Marker = ReadyMarker(
                710,
                ProcessStart - TimeSpan.FromSeconds(1)),
        };
        var verifier = new ServiceReadinessVerifier(
            platform,
            TimeSpan.FromSeconds(2),
            TimeSpan.FromSeconds(1));

        var exception = await Assert.ThrowsExactlyAsync<TimeoutException>(
            async () => await verifier.WaitAsync(
                Version,
                TimeSpan.FromSeconds(5)));

        StringAssert.Contains(exception.Message, "PID lifetime");
    }

    [TestMethod]
    public async Task MarkerWithoutCleanRecoveryAndFirstPipeOwnershipIsRejected()
    {
        var platform = new FakeReadinessPlatform(ProcessStart)
        {
            Observation = Running(710),
            Marker = ReadyMarker(710) with { IpcFirstInstanceOwned = false },
        };
        var verifier = new ServiceReadinessVerifier(
            platform,
            TimeSpan.FromSeconds(2),
            TimeSpan.FromSeconds(1));

        var exception = await Assert.ThrowsExactlyAsync<TimeoutException>(
            async () => await verifier.WaitAsync(
                Version,
                TimeSpan.FromSeconds(5)));

        StringAssert.Contains(exception.Message, "clean recovery and IPC ownership");
    }

    [TestMethod]
    public async Task SecurityValidationFailureFailsImmediately()
    {
        var platform = new FakeReadinessPlatform(ProcessStart)
        {
            Observation = Running(710),
            MarkerFailure = new UnauthorizedAccessException("injected insecure ACL"),
        };
        var verifier = new ServiceReadinessVerifier(
            platform,
            TimeSpan.FromSeconds(2),
            TimeSpan.FromSeconds(1));

        await Assert.ThrowsExactlyAsync<UnauthorizedAccessException>(
            async () => await verifier.WaitAsync(
                Version,
                TimeSpan.FromSeconds(5)));
        Assert.AreEqual(0, platform.DelayCount);
    }

    private static ServiceProcessObservation Running(
        int processId,
        DateTimeOffset? startedAt = null) =>
        new(true, processId, startedAt ?? ProcessStart);

    private static ServiceReadinessMarker ReadyMarker(
        int processId,
        DateTimeOffset? startedAt = null) =>
        new(
            ServiceReadinessMarker.CurrentSchemaVersion,
            Guid.Parse("02A53D91-6DBB-42BD-A586-B8128BBE6926"),
            processId,
            startedAt ?? ProcessStart,
            ProcessStart,
            Version,
            ServiceBootstrapRecoveryState.Clean,
            IpcFirstInstanceOwned: true);

    private sealed class FakeReadinessPlatform(DateTimeOffset now) :
        IServiceReadinessPlatform
    {
        internal ServiceProcessObservation Observation { get; set; } =
            new(false, 0, default);

        internal ServiceReadinessMarker? Marker { get; set; }

        internal Exception? MarkerFailure { get; set; }

        internal Func<ServiceProcessObservation>? Observe { get; set; }

        internal Func<ServiceReadinessMarker?>? ReadMarker { get; set; }

        internal int DelayCount { get; private set; }

        public DateTimeOffset UtcNow { get; private set; } = now;

        public ServiceProcessObservation ObserveServiceProcess() =>
            Observe?.Invoke() ?? Observation;

        public ServiceReadinessMarker? ReadSecureMarker()
        {
            if (MarkerFailure is not null)
            {
                throw MarkerFailure;
            }

            return ReadMarker?.Invoke() ?? Marker;
        }

        public ValueTask DelayAsync(
            TimeSpan delay,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            DelayCount++;
            UtcNow += delay;
            return ValueTask.CompletedTask;
        }
    }

    private sealed class RecordingMarkerSecurity :
        IJournalFileProtector,
        IProtectedFileAccessValidator
    {
        internal bool Protected { get; private set; }

        internal int ValidationCount { get; private set; }

        public void Protect(string path)
        {
            Assert.IsTrue(File.Exists(path));
            Protected = true;
        }

        public void Validate(string path)
        {
            Assert.IsTrue(Protected);
            Assert.IsTrue(File.Exists(path));
            ValidationCount++;
        }
    }
}
