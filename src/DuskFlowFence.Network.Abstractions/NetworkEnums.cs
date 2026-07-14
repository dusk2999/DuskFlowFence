namespace DuskFlowFence.Network.Abstractions;

public enum NetworkMediaKind
{
    Unknown,
    WiredEthernet,
    WirelessLan,
    MobileBroadband,
    Tunnel,
    Loopback,
    Virtual,
    Other,
}

public enum NetworkLinkState
{
    Unknown,
    Down,
    Dormant,
    LowerLayerDown,
    Testing,
    Up,
}

public enum NetworkProfileCategory
{
    Unknown,
    Public,
    Private,
    DomainAuthenticated,
}

/// <summary>
/// Windows' per-interface NCSI connectivity hint. Numeric values intentionally
/// match NL_NETWORK_CONNECTIVITY_LEVEL_HINT so the Windows adapter can map every
/// documented value without treating an unknown native value as healthy.
/// </summary>
public enum NetworkConnectivityLevelHint
{
    Unknown = 0,
    None = 1,
    LocalAccess = 2,
    InternetAccess = 3,
    ConstrainedInternetAccess = 4,
    Hidden = 5,
}

public enum NetworkChangeKind
{
    AddressChanged,
    AvailabilityChanged,
}

public enum InterfaceProbeOutcome
{
    Succeeded,
    Cancelled,
    TimedOut,
    InvalidRequest,
    SourceAddressUnavailable,
    InterfaceUnavailable,
    DestinationUnreachable,
    TransportFailure,
    TlsFailure,
    UnexpectedHttpStatus,
    UnsupportedAddressFamily,
}
