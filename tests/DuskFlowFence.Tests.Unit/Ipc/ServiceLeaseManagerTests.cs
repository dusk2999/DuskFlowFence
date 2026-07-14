using DuskFlowFence.Ipc;

namespace DuskFlowFence.Tests.Unit.Ipc;

[TestClass]
public sealed class ServiceLeaseManagerTests
{
    [TestMethod]
    public void OnlyOneUiLeaseCanOwnProtectionAtATime()
    {
        var time = new ManualTimeProvider();
        var manager = new ServiceLeaseManager(time, TimeSpan.FromSeconds(8));
        var firstIdentity = new ServiceLeaseIdentity(10, 1, "DESKTOP\\first");
        var secondIdentity = new ServiceLeaseIdentity(11, 1, "DESKTOP\\second");

        var first = manager.TryAcquire(firstIdentity, out var grant);
        var second = manager.TryAcquire(secondIdentity, out var deniedGrant);

        Assert.AreEqual(LeaseAcquireResult.Granted, first);
        Assert.IsNotNull(grant);
        Assert.AreEqual(LeaseAcquireResult.AlreadyOwned, second);
        Assert.IsNull(deniedGrant);
        Assert.HasCount(32, grant.StatusSigningKey);
        Assert.DoesNotContain(
            Convert.ToBase64String(grant.StatusSigningKey),
            grant.ToString(),
            StringComparison.Ordinal);
    }

    [TestMethod]
    public void DisconnectionDoesNotClearLeaseBeforeFailSafeTimeout()
    {
        var time = new ManualTimeProvider();
        var manager = new ServiceLeaseManager(time, TimeSpan.FromSeconds(8));
        var identity = new ServiceLeaseIdentity(10, 1, "DESKTOP\\user");
        _ = manager.TryAcquire(identity, out var grant);

        Assert.IsTrue(manager.MarkDisconnected(grant!.Lease.LeaseId, identity));
        time.Advance(TimeSpan.FromSeconds(7));

        Assert.IsFalse(manager.TryTakeExpired(out _));
        Assert.IsNotNull(manager.GetCurrent());
    }

    [TestMethod]
    public void ExpiredLeaseIsTakenExactlyOnceForRecovery()
    {
        var time = new ManualTimeProvider();
        var manager = new ServiceLeaseManager(time, TimeSpan.FromSeconds(8));
        var identity = new ServiceLeaseIdentity(10, 1, "DESKTOP\\user");
        _ = manager.TryAcquire(identity, out var grant);
        time.Advance(TimeSpan.FromSeconds(8));

        var first = manager.TryTakeExpired(out var expired);
        var second = manager.TryTakeExpired(out var duplicate);

        Assert.IsTrue(first);
        Assert.AreEqual(grant!.Lease.LeaseId, expired!.LeaseId);
        Assert.IsFalse(second);
        Assert.IsNull(duplicate);
    }

    [TestMethod]
    public void NewOwnerIsDeniedUntilExpiredLeaseRecoveryCompletes()
    {
        var time = new ManualTimeProvider();
        var manager = new ServiceLeaseManager(time, TimeSpan.FromSeconds(8));
        var expiredIdentity = new ServiceLeaseIdentity(10, 1, "DESKTOP\\expired");
        var replacementIdentity = new ServiceLeaseIdentity(11, 1, "DESKTOP\\replacement");
        _ = manager.TryAcquire(expiredIdentity, out _);
        time.Advance(TimeSpan.FromSeconds(8));

        Assert.IsTrue(manager.TryTakeExpired(out _));
        Assert.AreEqual(
            LeaseAcquireResult.AlreadyOwned,
            manager.TryAcquire(replacementIdentity, out var deniedGrant));
        Assert.IsNull(deniedGrant);

        manager.CompleteExpiredLeaseRecovery();

        Assert.AreEqual(
            LeaseAcquireResult.Granted,
            manager.TryAcquire(replacementIdentity, out var replacementGrant));
        Assert.IsNotNull(replacementGrant);
    }

    [TestMethod]
    public void ExpiredLeaseRecoveryCannotBeCompletedWithoutPendingRecovery()
    {
        var manager = new ServiceLeaseManager(
            new ManualTimeProvider(),
            TimeSpan.FromSeconds(8));

        _ = Assert.Throws<InvalidOperationException>(
            manager.CompleteExpiredLeaseRecovery);
    }

    [TestMethod]
    public void HeartbeatMustMatchBothLeaseAndOsIdentity()
    {
        var time = new ManualTimeProvider();
        var manager = new ServiceLeaseManager(time, TimeSpan.FromSeconds(8));
        var identity = new ServiceLeaseIdentity(10, 1, "DESKTOP\\user");
        _ = manager.TryAcquire(identity, out var grant);
        time.Advance(TimeSpan.FromSeconds(6));

        Assert.IsFalse(manager.TryHeartbeat(
            grant!.Lease.LeaseId,
            identity with { ProcessId = 11 }));
        Assert.IsTrue(manager.TryHeartbeat(grant.Lease.LeaseId, identity));
        time.Advance(TimeSpan.FromSeconds(6));
        Assert.IsFalse(manager.TryTakeExpired(out _));
    }

    [TestMethod]
    public void ExplicitCompletionAllowsImmediateNextOwner()
    {
        var manager = new ServiceLeaseManager(
            new ManualTimeProvider(),
            TimeSpan.FromSeconds(8));
        var identity = new ServiceLeaseIdentity(10, 1, "DESKTOP\\user");
        _ = manager.TryAcquire(identity, out var grant);

        Assert.IsTrue(manager.Complete(grant!.Lease.LeaseId, identity));
        Assert.AreEqual(
            LeaseAcquireResult.Granted,
            manager.TryAcquire(identity with { ProcessId = 11 }, out _));
    }

    [TestMethod]
    public void SystemSuspendDoesNotExpireUiLeaseAndResumeStartsFreshWindow()
    {
        var time = new ManualTimeProvider();
        var manager = new ServiceLeaseManager(time, TimeSpan.FromSeconds(8));
        var identity = new ServiceLeaseIdentity(10, 1, "DESKTOP\\user");
        _ = manager.TryAcquire(identity, out var grant);

        time.Advance(TimeSpan.FromSeconds(2));
        manager.PauseExpirationForSystemSuspend();
        time.Advance(TimeSpan.FromHours(2));
        Assert.IsFalse(manager.TryTakeExpired(out _));

        manager.ResumeExpirationAfterSystemSuspend();
        time.Advance(TimeSpan.FromSeconds(7));
        Assert.IsFalse(manager.TryTakeExpired(out _));
        time.Advance(TimeSpan.FromSeconds(1));
        Assert.IsTrue(manager.TryTakeExpired(out var expired));
        Assert.AreEqual(grant!.Lease.LeaseId, expired!.LeaseId);
    }

    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow = DateTimeOffset.UtcNow;

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public void Advance(TimeSpan duration)
        {
            _utcNow += duration;
        }
    }
}
