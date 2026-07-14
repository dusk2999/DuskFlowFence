using System.Net;
using System.Net.Sockets;

namespace DuskFlowFence.Configuration;

public enum SettingsValidationSeverity
{
    Warning,
    Error,
}

public sealed record SettingsValidationIssue(
    string Code,
    string Property,
    SettingsValidationSeverity Severity);

public sealed record SettingsValidationResult(
    IReadOnlyList<SettingsValidationIssue> Issues)
{
    public bool IsValid => Issues.All(
        issue => issue.Severity != SettingsValidationSeverity.Error);
}

public static class SettingsValidator
{
    public static SettingsValidationResult Validate(
        DuskFlowFenceSettings settings,
        bool requireProtectionReady,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var issues = new List<SettingsValidationIssue>();

        if (settings.SchemaVersion != DuskFlowFenceSettings.CurrentSchemaVersion)
        {
            AddError(issues, "settings.schema.unsupported", nameof(settings.SchemaVersion));
        }

        ValidateCampusProbe(settings.CampusProbeUri, issues);
        ValidateSsids(settings.CampusSsids, issues);
        ValidateDomains(settings.CampusInternalDomains, issues);
        ValidateCidrs(settings.CampusIpv4Cidrs, issues);
        ValidateDoh(settings.ExternalDoh, requireProtectionReady, issues);
        ValidateAdditionalDohAddresses(settings.AdditionalDohAddresses, issues);
        ValidateRememberedNetworks(settings.RememberedNetworks, issues);
        ValidateDiagnosticLogging(settings, timeProvider ?? TimeProvider.System, issues);

        if (settings.PromptCooldownSeconds is < 5 or > 10)
        {
            AddError(
                issues,
                "settings.cooldown.out-of-range",
                nameof(settings.PromptCooldownSeconds));
        }

        if (!string.IsNullOrWhiteSpace(settings.V2rayNPath)
            && (!Path.IsPathFullyQualified(settings.V2rayNPath)
                || settings.V2rayNPath.IndexOfAny(Path.GetInvalidPathChars()) >= 0))
        {
            AddError(issues, "settings.v2rayn.invalid-path", nameof(settings.V2rayNPath));
        }

        return new SettingsValidationResult(issues.AsReadOnly());
    }

    private static void ValidateDiagnosticLogging(
        DuskFlowFenceSettings settings,
        TimeProvider timeProvider,
        List<SettingsValidationIssue> issues)
    {
        var now = timeProvider.GetUtcNow();
        if (settings.DiagnosticLogLevel == DiagnosticLogLevel.Normal)
        {
            if (settings.DetailedDiagnosticsExpiresAt is not null)
            {
                AddError(
                    issues,
                    "settings.diagnostics.expiry-with-normal-level",
                    nameof(settings.DetailedDiagnosticsExpiresAt));
            }

            return;
        }

        if (settings.DetailedDiagnosticsExpiresAt is null)
        {
            AddError(
                issues,
                "settings.diagnostics.expiry-required",
                nameof(settings.DetailedDiagnosticsExpiresAt));
            return;
        }

        if (settings.DetailedDiagnosticsExpiresAt > now.AddMinutes(30))
        {
            AddError(
                issues,
                "settings.diagnostics.expiry-too-long",
                nameof(settings.DetailedDiagnosticsExpiresAt));
        }
        else if (settings.DetailedDiagnosticsExpiresAt <= now)
        {
            issues.Add(new SettingsValidationIssue(
                "settings.diagnostics.expired",
                nameof(settings.DetailedDiagnosticsExpiresAt),
                SettingsValidationSeverity.Warning));
        }
    }

    private static void ValidateCampusProbe(
        string value,
        List<SettingsValidationIssue> issues)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
            || !string.IsNullOrEmpty(uri.UserInfo)
            || string.IsNullOrWhiteSpace(uri.Host))
        {
            AddError(issues, "settings.campus-probe.invalid", nameof(DuskFlowFenceSettings.CampusProbeUri));
        }
    }

    private static void ValidateSsids(
        string[]? values,
        List<SettingsValidationIssue> issues)
    {
        if (values is null
            || values.Length == 0
            || values.Length > 64
            || values.Any(value => string.IsNullOrWhiteSpace(value)
                || value.Length > 32
                || value.Any(char.IsControl))
            || values.Distinct(StringComparer.OrdinalIgnoreCase).Count() != values.Length)
        {
            AddError(issues, "settings.campus-ssid.invalid", nameof(DuskFlowFenceSettings.CampusSsids));
        }
    }

    private static void ValidateDomains(
        string[]? values,
        List<SettingsValidationIssue> issues)
    {
        if (values is null
            || values.Length > 256
            || values.Any(value => !IsValidDnsSuffix(value))
            || values.Distinct(StringComparer.OrdinalIgnoreCase).Count() != values.Length)
        {
            AddError(issues, "settings.campus-domain.invalid", nameof(DuskFlowFenceSettings.CampusInternalDomains));
        }
    }

    private static void ValidateCidrs(
        string[]? values,
        List<SettingsValidationIssue> issues)
    {
        if (values is null
            || values.Length > 256
            || values.Any(value => !IsValidIpv4Cidr(value))
            || values.Distinct(StringComparer.OrdinalIgnoreCase).Count() != values.Length)
        {
            AddError(issues, "settings.campus-cidr.invalid", nameof(DuskFlowFenceSettings.CampusIpv4Cidrs));
        }
    }

    private static void ValidateDoh(
        DohProfile? profile,
        bool required,
        List<SettingsValidationIssue> issues)
    {
        if (profile is null)
        {
            if (required)
            {
                AddError(issues, "settings.doh.required", nameof(DuskFlowFenceSettings.ExternalDoh));
            }

            return;
        }

        if (string.IsNullOrWhiteSpace(profile.DisplayName)
            || profile.DisplayName.Length > 80
            || profile.DisplayName.Any(char.IsControl)
            || !Uri.TryCreate(profile.Endpoint, UriKind.Absolute, out var endpoint)
            || endpoint.Scheme != Uri.UriSchemeHttps
            || !string.IsNullOrEmpty(endpoint.UserInfo)
            || string.IsNullOrWhiteSpace(endpoint.Host)
            || string.IsNullOrWhiteSpace(profile.TlsHostName)
            || !string.Equals(endpoint.Host, profile.TlsHostName, StringComparison.OrdinalIgnoreCase)
            || !IsValidDnsSuffix(profile.TlsHostName)
            || profile.BootstrapAddresses is null
            || profile.BootstrapAddresses.Length == 0
            || profile.BootstrapAddresses.Length > 16
            || profile.BootstrapAddresses.Any(address =>
                !IPAddress.TryParse(address, out var parsed)
                || parsed.IsIPv6LinkLocal
                || IPAddress.IsLoopback(parsed)))
        {
            AddError(issues, "settings.doh.invalid", nameof(DuskFlowFenceSettings.ExternalDoh));
        }
    }

    private static void ValidateRememberedNetworks(
        RememberedNetwork[]? values,
        List<SettingsValidationIssue> issues)
    {
        if (values is null
            || values.Length > 512
            || values.Any(value => value is null
                || !IsFingerprint(value.FingerprintId)
                || value.Role == DuskFlowFence.Domain.RememberedInterfaceRole.None
                || value.ConfirmedAt == default
                || value.DisplayLabel?.Any(char.IsControl) == true
                || value.DisplayLabel?.Length > 80)
            || values.Select(value => value.FingerprintId)
                .Distinct(StringComparer.Ordinal).Count() != values.Length)
        {
            AddError(issues, "settings.remembered-network.invalid", nameof(DuskFlowFenceSettings.RememberedNetworks));
        }
    }

    private static void ValidateAdditionalDohAddresses(
        string[]? values,
        List<SettingsValidationIssue> issues)
    {
        if (values is null
            || values.Length > 64
            || values.Any(static value =>
                !IPAddress.TryParse(value, out var address)
                || IPAddress.IsLoopback(address)
                || address.IsIPv6LinkLocal
                || address.Equals(IPAddress.Any)
                || address.Equals(IPAddress.IPv6Any)
                || address.Equals(IPAddress.None)
                || address.Equals(IPAddress.IPv6None))
            || values.Distinct(StringComparer.OrdinalIgnoreCase).Count() != values.Length)
        {
            AddError(
                issues,
                "settings.doh-additional-address.invalid",
                nameof(DuskFlowFenceSettings.AdditionalDohAddresses));
        }
    }

    private static bool IsValidDnsSuffix(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 253)
        {
            return false;
        }

        var normalized = value.Trim().TrimEnd('.');
        if (normalized.Length == 0 || IPAddress.TryParse(normalized, out _))
        {
            return false;
        }

        return normalized.Split('.').All(label =>
            label.Length is > 0 and <= 63
            && label[0] != '-'
            && label[^1] != '-'
            && label.All(character => char.IsAsciiLetterOrDigit(character) || character == '-'));
    }

    private static bool IsValidIpv4Cidr(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var parts = value.Split('/', StringSplitOptions.None);
        if (parts.Length != 2
            || !IPAddress.TryParse(parts[0], out var address)
            || address.AddressFamily != AddressFamily.InterNetwork
            || !int.TryParse(parts[1], out var prefix)
            || prefix is < 0 or > 32)
        {
            return false;
        }

        var bytes = address.GetAddressBytes();
        var hostBits = 32 - prefix;
        for (var bit = 0; bit < hostBits; bit++)
        {
            var byteIndex = 3 - (bit / 8);
            var bitMask = 1 << (bit % 8);
            if ((bytes[byteIndex] & bitMask) != 0)
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsFingerprint(string? value)
    {
        return value is { Length: 64 }
            && value.All(character => char.IsAsciiHexDigit(character));
    }

    private static void AddError(
        List<SettingsValidationIssue> issues,
        string code,
        string property)
    {
        issues.Add(new SettingsValidationIssue(
            code,
            property,
            SettingsValidationSeverity.Error));
    }
}
