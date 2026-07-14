using DuskFlowFence.Domain;

namespace DuskFlowFence.Network.Abstractions;

public static class NetworkConnectivityHealth
{
    public static HealthStatus ToRawPublicHealth(
        NetworkConnectivityLevelHint connectivityLevel)
    {
        return connectivityLevel switch
        {
            NetworkConnectivityLevelHint.InternetAccess => HealthStatus.Healthy,
            NetworkConnectivityLevelHint.None
                or NetworkConnectivityLevelHint.LocalAccess
                or NetworkConnectivityLevelHint.ConstrainedInternetAccess
                or NetworkConnectivityLevelHint.Hidden => HealthStatus.Unhealthy,
            NetworkConnectivityLevelHint.Unknown => HealthStatus.Unknown,
            _ => HealthStatus.Unknown,
        };
    }
}
