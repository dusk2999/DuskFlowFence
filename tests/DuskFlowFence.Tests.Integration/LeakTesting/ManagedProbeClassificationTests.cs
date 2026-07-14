using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;
using DuskFlowFence.Service.Runtime;

namespace DuskFlowFence.Tests.Integration.LeakTesting;

[TestClass]
public sealed class ManagedProbeClassificationTests
{
    [TestMethod]
    public void BlockedProbePassesOnlyAfterManagedRequestWasIssued()
    {
        var result = new ProxyNodeHealthProbeResult(
            ProxyNodeHealth.Unhealthy,
            "node-connect-failed")
        {
            ManagedRequestIssued = true,
        };

        var check = RuntimeLeakSelfTestRunner.FromNodeProbe(
            LeakSelfTestCheckKind.ProxyTcp,
            result,
            expectBlocked: true);

        Assert.AreEqual(LeakSelfTestState.Passed, check.State);
        Assert.AreEqual(
            "leak-test.managed-request-issued-under-blocking-policy",
            check.ReasonCode);
    }

    [TestMethod]
    [DataRow(ProxyNodeHealth.Unknown)]
    [DataRow(ProxyNodeHealth.Unhealthy)]
    public void MissingManagedRequestCannotSelfCertifyBlocking(ProxyNodeHealth health)
    {
        var result = new ProxyNodeHealthProbeResult(health, "local-socks-unavailable");

        var check = RuntimeLeakSelfTestRunner.FromNodeProbe(
            LeakSelfTestCheckKind.ProxyTcp,
            result,
            expectBlocked: true);

        Assert.AreEqual(LeakSelfTestState.Failed, check.State);
        Assert.AreEqual("local-socks-unavailable", check.ReasonCode);
    }

    [TestMethod]
    public void HealthyManagedProbeFailsWhenBlockingWasExpected()
    {
        var result = new ProxyNodeHealthProbeResult(
            ProxyNodeHealth.Healthy,
            "unexpected-egress")
        {
            ManagedRequestIssued = true,
        };

        var check = RuntimeLeakSelfTestRunner.FromNodeProbe(
            LeakSelfTestCheckKind.ProxyTcp,
            result,
            expectBlocked: true);

        Assert.AreEqual(LeakSelfTestState.Failed, check.State);
        Assert.AreEqual("unexpected-egress", check.ReasonCode);
    }
}
