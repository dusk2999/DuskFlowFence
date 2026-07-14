using System.ComponentModel;
using System.Security.Principal;
using DuskFlowFence.Service.Runtime;
using Microsoft.Win32.SafeHandles;

namespace DuskFlowFence.Tests.Integration.ServiceCoordination;

[TestClass]
public sealed class ManagedChildProcessSupervisorTests
{
    private static readonly ManagedChildProcess Child = new(
        ManagedChildKind.DnsBroker,
        4242,
        Path.GetFullPath(@"C:\Program Files\DuskFlowFence\DuskFlowFence.DnsBroker.exe"),
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        new DateTimeOffset(2026, 7, 14, 1, 2, 3, TimeSpan.Zero),
        Path.GetFullPath(@"C:\ProgramData\DuskFlowFence\sessions\dns.json"));

    private static readonly ManagedChildProcess RelayChild = new(
        ManagedChildKind.DirectRelay,
        4343,
        Path.GetFullPath(@"C:\Program Files\DuskFlowFence\DuskFlowFence.DirectRelay.exe"),
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        new DateTimeOffset(2026, 7, 14, 1, 2, 4, TimeSpan.Zero),
        Path.GetFullPath(@"C:\ProgramData\DuskFlowFence\sessions\relay.json"));

    [TestMethod]
    public async Task ConfirmedExitIsTheOnlyOutcomeThatRemovesTrackedIdentity()
    {
        var platform = new FakePlatform
        {
            Outcome = ManagedChildTerminationOutcome.ConfirmedExited,
        };
        using var supervisor = CreateSupervisor(platform);

        await supervisor.StopAllAsync();

        Assert.IsEmpty(supervisor.Children);
        Assert.HasCount(1, platform.Requests);
        Assert.AreEqual(Child, platform.Requests[0]);
    }

    [TestMethod]
    public async Task PidReuseIdentityMismatchIsNeverKilledOrForgotten()
    {
        var platform = new FakePlatform
        {
            Outcome = ManagedChildTerminationOutcome.IdentityMismatch,
        };
        using var supervisor = CreateSupervisor(platform);

        var exception = await Assert.ThrowsExactlyAsync<ManagedChildProcessIdentityException>(
            async () => await supervisor.StopAllAsync());

        Assert.AreEqual(Child, exception.RecordedIdentity);
        CollectionAssert.AreEqual(new[] { Child }, supervisor.Children.ToArray());
    }

    [TestMethod]
    public async Task FailureForOneIdentityDoesNotPreventStoppingOtherManagedHelpers()
    {
        var platform = new FakePlatform();
        platform.Outcomes[ManagedChildKind.DnsBroker] =
            ManagedChildTerminationOutcome.IdentityMismatch;
        platform.Outcomes[ManagedChildKind.DirectRelay] =
            ManagedChildTerminationOutcome.ConfirmedExited;
        using var supervisor = CreateSupervisor(platform, [Child, RelayChild]);

        var exception = await Assert.ThrowsExactlyAsync<ManagedChildProcessIdentityException>(
            async () => await supervisor.StopAllAsync());

        Assert.AreEqual(Child, exception.RecordedIdentity);
        CollectionAssert.AreEqual(new[] { Child }, supervisor.Children.ToArray());
        CollectionAssert.AreEquivalent(
            new[] { Child, RelayChild },
            platform.Requests.ToArray());
    }

    [TestMethod]
    public async Task KillFailurePropagatesAndRetainsTrackedIdentity()
    {
        var failure = new Win32Exception(5, "access denied");
        var platform = new FakePlatform { Failure = failure };
        using var supervisor = CreateSupervisor(platform);

        var observed = await Assert.ThrowsExactlyAsync<Win32Exception>(
            async () => await supervisor.StopAllAsync());

        Assert.AreSame(failure, observed);
        CollectionAssert.AreEqual(new[] { Child }, supervisor.Children.ToArray());
    }

    [TestMethod]
    public async Task WaitTimeoutPropagatesAndRetainsTrackedIdentity()
    {
        var failure = new TimeoutException("simulated wait timeout");
        var platform = new FakePlatform { Failure = failure };
        using var supervisor = CreateSupervisor(platform);

        var observed = await Assert.ThrowsExactlyAsync<TimeoutException>(
            async () => await supervisor.StopAllAsync());

        Assert.AreSame(failure, observed);
        CollectionAssert.AreEqual(new[] { Child }, supervisor.Children.ToArray());
    }

    [TestMethod]
    public async Task JobCreationIsDeferredUntilTheFirstChildLaunch()
    {
        var jobFactoryCalls = 0;
        var expected = new InvalidOperationException("simulated Job API failure");
        using var supervisor = new WindowsRestrictedChildProcessSupervisor(
            () =>
            {
                jobFactoryCalls++;
                throw expected;
            },
            new FakePlatform(),
            []);

        await supervisor.StopAllAsync();
        Assert.AreEqual(
            0,
            jobFactoryCalls,
            "An empty recovery cleanup must not create a child-process Job.");

        var directory = Directory.CreateTempSubdirectory(
            "DuskFlowFence-LazyJob-");
        try
        {
            var executable = Path.Combine(directory.FullName, "child.exe");
            var configuration = Path.Combine(directory.FullName, "session.json");
            await File.WriteAllBytesAsync(executable, [0x4D, 0x5A]);
            await File.WriteAllTextAsync(configuration, "{}");
            var session = new InteractiveUserSession(
                1,
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                "test-user");

            var observed = await Assert.ThrowsExactlyAsync<InvalidOperationException>(
                async () => await supervisor.StartAsync(
                    ManagedChildKind.DnsBroker,
                    executable,
                    configuration,
                    session));

            Assert.AreSame(expected, observed);
            Assert.AreEqual(1, jobFactoryCalls);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static WindowsRestrictedChildProcessSupervisor CreateSupervisor(
        IManagedChildProcessPlatform platform,
        IEnumerable<ManagedChildProcess>? children = null)
    {
        return new WindowsRestrictedChildProcessSupervisor(
            new SafeFileHandle(new IntPtr(1), ownsHandle: false),
            platform,
            children ?? [Child]);
    }

    private sealed class FakePlatform : IManagedChildProcessPlatform
    {
        internal ManagedChildTerminationOutcome Outcome { get; init; }

        internal Exception? Failure { get; init; }

        internal Dictionary<ManagedChildKind, ManagedChildTerminationOutcome> Outcomes { get; } = [];

        internal List<ManagedChildProcess> Requests { get; } = [];

        public ValueTask<ManagedChildTerminationOutcome> TerminateTreeAndWaitAsync(
            ManagedChildProcess expected,
            TimeSpan timeout,
            CancellationToken cancellationToken = default)
        {
            Requests.Add(expected);
            if (Failure is not null)
            {
                return ValueTask.FromException<ManagedChildTerminationOutcome>(Failure);
            }

            return ValueTask.FromResult(
                Outcomes.TryGetValue(expected.Kind, out var outcome)
                    ? outcome
                    : Outcome);
        }
    }
}
