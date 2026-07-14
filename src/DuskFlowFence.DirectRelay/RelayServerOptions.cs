namespace DuskFlowFence.DirectRelay;

public sealed record RelayServerOptions
{
    public static RelayServerOptions Default { get; } = new(
        maximumConcurrentSessions: 256,
        maximumConcurrentUdpDatagrams: 256,
        maximumUdpDatagramSize: 65_507,
        handshakeTimeout: TimeSpan.FromSeconds(10),
        sessionIdleTimeout: TimeSpan.FromMinutes(2),
        udpResponseTimeout: TimeSpan.FromSeconds(10),
        maximumUdpFlowsPerSession: 64,
        udpFlowIdleTimeout: TimeSpan.FromSeconds(30));

    public RelayServerOptions(
        int maximumConcurrentSessions,
        int maximumConcurrentUdpDatagrams,
        int maximumUdpDatagramSize,
        TimeSpan handshakeTimeout,
        TimeSpan sessionIdleTimeout,
        TimeSpan udpResponseTimeout,
        int maximumUdpFlowsPerSession = 64,
        TimeSpan? udpFlowIdleTimeout = null)
    {
        if (maximumConcurrentSessions is < 1 or > 4096)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumConcurrentSessions));
        }

        if (maximumConcurrentUdpDatagrams is < 1 or > 4096)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumConcurrentUdpDatagrams));
        }

        if (maximumUdpDatagramSize is < 512 or > 65_507)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumUdpDatagramSize));
        }

        if (maximumUdpFlowsPerSession is < 1 or > 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumUdpFlowsPerSession));
        }

        ValidateTimeout(handshakeTimeout, nameof(handshakeTimeout));
        ValidateTimeout(sessionIdleTimeout, nameof(sessionIdleTimeout));
        ValidateTimeout(udpResponseTimeout, nameof(udpResponseTimeout));
        var effectiveUdpFlowIdleTimeout = udpFlowIdleTimeout ?? TimeSpan.FromSeconds(30);
        ValidateTimeout(effectiveUdpFlowIdleTimeout, nameof(udpFlowIdleTimeout));

        MaximumConcurrentSessions = maximumConcurrentSessions;
        MaximumConcurrentUdpDatagrams = maximumConcurrentUdpDatagrams;
        MaximumUdpDatagramSize = maximumUdpDatagramSize;
        HandshakeTimeout = handshakeTimeout;
        SessionIdleTimeout = sessionIdleTimeout;
        UdpResponseTimeout = udpResponseTimeout;
        MaximumUdpFlowsPerSession = maximumUdpFlowsPerSession;
        UdpFlowIdleTimeout = effectiveUdpFlowIdleTimeout;
    }

    public int MaximumConcurrentSessions { get; }

    public int MaximumConcurrentUdpDatagrams { get; }

    public int MaximumUdpDatagramSize { get; }

    public TimeSpan HandshakeTimeout { get; }

    public TimeSpan SessionIdleTimeout { get; }

    public TimeSpan UdpResponseTimeout { get; }

    public int MaximumUdpFlowsPerSession { get; }

    public TimeSpan UdpFlowIdleTimeout { get; }

    private static void ValidateTimeout(TimeSpan value, string parameterName)
    {
        if (value < TimeSpan.FromMilliseconds(100) || value > TimeSpan.FromHours(1))
        {
            throw new ArgumentOutOfRangeException(parameterName);
        }
    }
}
