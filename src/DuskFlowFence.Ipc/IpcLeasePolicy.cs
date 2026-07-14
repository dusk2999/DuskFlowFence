namespace DuskFlowFence.Ipc;

public static class IpcLeasePolicy
{
    public static TimeSpan HeartbeatInterval { get; } = TimeSpan.FromSeconds(2);

    public static TimeSpan ServiceLeaseTimeout { get; } = TimeSpan.FromSeconds(15);

    public static TimeSpan MinimumAcceptedLeaseTimeout { get; } =
        TimeSpan.FromSeconds(6);

    public static TimeSpan MaximumAcceptedLeaseTimeout { get; } =
        TimeSpan.FromMinutes(1);

    public static bool Accepts(ServiceHello hello)
    {
        ArgumentNullException.ThrowIfNull(hello);
        return hello.HeartbeatInterval == HeartbeatInterval
            && hello.LeaseTimeout >= MinimumAcceptedLeaseTimeout
            && hello.LeaseTimeout <= MaximumAcceptedLeaseTimeout;
    }
}
