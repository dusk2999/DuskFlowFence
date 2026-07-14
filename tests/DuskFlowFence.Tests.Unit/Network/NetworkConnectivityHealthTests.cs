using DuskFlowFence.Domain;
using DuskFlowFence.Network.Abstractions;

namespace DuskFlowFence.Tests.Unit.Network;

[TestClass]
public sealed class NetworkConnectivityHealthTests
{
    [TestMethod]
    [DataRow(NetworkConnectivityLevelHint.Unknown, HealthStatus.Unknown)]
    [DataRow(NetworkConnectivityLevelHint.None, HealthStatus.Unhealthy)]
    [DataRow(NetworkConnectivityLevelHint.LocalAccess, HealthStatus.Unhealthy)]
    [DataRow(NetworkConnectivityLevelHint.InternetAccess, HealthStatus.Healthy)]
    [DataRow(NetworkConnectivityLevelHint.ConstrainedInternetAccess, HealthStatus.Unhealthy)]
    [DataRow(NetworkConnectivityLevelHint.Hidden, HealthStatus.Unhealthy)]
    public void EveryDocumentedConnectivityHintHasAnExplicitFailClosedMapping(
        NetworkConnectivityLevelHint hint,
        HealthStatus expected)
    {
        Assert.AreEqual(expected, NetworkConnectivityHealth.ToRawPublicHealth(hint));
    }

    [TestMethod]
    public void UndefinedConnectivityHintDoesNotBecomeHealthy()
    {
        var undefined = (NetworkConnectivityLevelHint)int.MaxValue;

        Assert.AreEqual(
            HealthStatus.Unknown,
            NetworkConnectivityHealth.ToRawPublicHealth(undefined));
    }
}
