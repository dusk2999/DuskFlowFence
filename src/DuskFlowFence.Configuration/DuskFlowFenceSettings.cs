using DuskFlowFence.Domain;

namespace DuskFlowFence.Configuration;

public enum WindowCloseBehavior
{
    MinimizeToTray,
    ConfirmExit,
}

public enum DiagnosticLogLevel
{
    Normal,
    Detailed,
}

public sealed record DohProfile
{
    public string DisplayName { get; init; } = string.Empty;

    public string Endpoint { get; init; } = string.Empty;

    public string TlsHostName { get; init; } = string.Empty;

    public string[] BootstrapAddresses { get; init; } = [];
}

public sealed record RememberedNetwork
{
    public required string FingerprintId { get; init; }

    public required RememberedInterfaceRole Role { get; init; }

    public required DateTimeOffset ConfirmedAt { get; init; }

    public string? DisplayLabel { get; init; }
}

public sealed record DuskFlowFenceSettings
{
    public const int CurrentSchemaVersion = 1;
    public const string DefaultCampusProbe =
        "http://172.16.206.150/cas/login.action";

    public int SchemaVersion { get; init; } = CurrentSchemaVersion;

    public string CampusProbeUri { get; init; } = DefaultCampusProbe;

    public string[] CampusSsids { get; init; } = ["aygxy"];

    public string[] CampusInternalDomains { get; init; } = [];

    public string[] CampusIpv4Cidrs { get; init; } = [];

    public DohProfile? ExternalDoh { get; init; }

    /// <summary>
    /// Additional literal DoH endpoint addresses that must never be reached
    /// through a campus interface outside a current outage override.
    /// The built-in catalog is always enforced separately.
    /// </summary>
    public string[] AdditionalDohAddresses { get; init; } = [];

    public int PromptCooldownSeconds { get; init; } = 8;

    public string? V2rayNPath { get; init; }

    public bool StartWithWindows { get; init; }

    public bool CheckForUpdates { get; init; } = true;

    public bool NormalLoggingEnabled { get; init; } = true;

    public DiagnosticLogLevel DiagnosticLogLevel { get; init; } =
        DiagnosticLogLevel.Normal;

    public DateTimeOffset? DetailedDiagnosticsExpiresAt { get; init; }

    public WindowCloseBehavior WindowCloseBehavior { get; init; } =
        WindowCloseBehavior.MinimizeToTray;

    public RememberedNetwork[] RememberedNetworks { get; init; } = [];

    public bool FirstRunCompleted { get; init; }

    public DiagnosticLogLevel GetEffectiveDiagnosticLogLevel(DateTimeOffset now)
    {
        return DiagnosticLogLevel == DiagnosticLogLevel.Detailed
            && DetailedDiagnosticsExpiresAt > now
            ? DiagnosticLogLevel.Detailed
            : DiagnosticLogLevel.Normal;
    }
}
