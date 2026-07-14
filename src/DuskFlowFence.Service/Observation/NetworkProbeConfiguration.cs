using System.Net;

namespace DuskFlowFence.Service.Observation;

public sealed class NetworkProbeConfiguration
{
    public NetworkProbeConfiguration(
        Uri campusDetectionUrl,
        TimeSpan icmpTimeout,
        int maximumConcurrency = 4)
    {
        ArgumentNullException.ThrowIfNull(campusDetectionUrl);
        if (!IPAddress.TryParse(campusDetectionUrl.Host, out var campusAddress)
            || campusAddress.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            throw new ArgumentException(
                "The campus detection URL must contain a literal IPv4 host.",
                nameof(campusDetectionUrl));
        }

        if (icmpTimeout <= TimeSpan.Zero || icmpTimeout > TimeSpan.FromSeconds(30))
        {
            throw new ArgumentOutOfRangeException(nameof(icmpTimeout));
        }

        if (maximumConcurrency is < 1 or > 32)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumConcurrency));
        }

        CampusDetectionUrl = campusDetectionUrl;
        CampusProbeAddress = campusAddress;
        IcmpTimeout = icmpTimeout;
        MaximumConcurrency = maximumConcurrency;
    }

    public Uri CampusDetectionUrl { get; }

    public IPAddress CampusProbeAddress { get; }

    public TimeSpan IcmpTimeout { get; }

    public int MaximumConcurrency { get; }

    public static NetworkProbeConfiguration Default { get; } = new(
        new Uri("http://172.16.206.150/cas/login.action", UriKind.Absolute),
        TimeSpan.FromSeconds(2));
}
