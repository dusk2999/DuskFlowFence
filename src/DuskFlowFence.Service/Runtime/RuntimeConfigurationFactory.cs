using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using DuskFlowFence.Configuration;
using DuskFlowFence.DirectRelay;
using DuskFlowFence.DnsBroker;
using DuskFlowFence.Domain;

namespace DuskFlowFence.Service.Runtime;

public sealed record RuntimeConfigurationPlan(
    long Generation,
    int DnsBrokerPort,
    int DirectRelayPort,
    string RelayUsername,
    string RelayPassword,
    string MobileInterfaceName,
    SessionConfigurationDocument DnsBroker,
    RelaySessionConfigurationDocument DirectRelay,
    string DnsBrokerConfigurationPath,
    string DirectRelayConfigurationPath,
    SecurityIdentifier ChildSid);

public sealed class RuntimeConfigurationFactory
{
    private readonly string _sessionDirectory;
    private readonly IInteractiveUserSessionResolver _interactiveUser;

    public RuntimeConfigurationFactory(
        string sessionDirectory,
        IInteractiveUserSessionResolver interactiveUser)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionDirectory);
        if (!Path.IsPathFullyQualified(sessionDirectory))
        {
            throw new ArgumentException(
                "The runtime session directory must be absolute.",
                nameof(sessionDirectory));
        }

        _sessionDirectory = Path.GetFullPath(sessionDirectory);
        _interactiveUser = interactiveUser
            ?? throw new ArgumentNullException(nameof(interactiveUser));
    }

    public RuntimeConfigurationPlan Create(
        PolicySnapshot snapshot,
        DuskFlowFenceSettings settings)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(settings);
        var interactive = _interactiveUser.ResolveActive();
        var brokerPort = AllocateLoopbackPort();
        var relayPort = AllocateLoopbackPort(excluding: brokerPort);
        var credential = RelaySessionCredentialMaterial.Generate();
        var external = CreateExternalDns(snapshot, settings);
        var campus = CreateCampusDns(snapshot);
        var broker = new SessionConfigurationDocument
        {
            SchemaVersion = 1,
            Listen = new ListenerConfigurationDocument
            {
                Ipv4Address = IPAddress.Loopback.ToString(),
                Ipv6Address = IPAddress.IPv6Loopback.ToString(),
                Port = brokerPort,
            },
            Policy = new PolicyConfigurationDocument
            {
                Generation = snapshot.Generation,
                ExactInternalDomains = settings.CampusInternalDomains,
                CampusDhcpSuffixes = snapshot.Network.CampusInterfaces
                    .SelectMany(static item => item.Facts.Snapshot.DnsSuffixes)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToArray(),
                UserInternalSuffixes = settings.CampusInternalDomains,
                CampusDns = campus,
                ExternalDns = external,
            },
        };
        var directIpv4 = CreateRelayBinding(
            snapshot,
            snapshot.Traffic.DirectPublicIpv4,
            AddressFamily.InterNetwork);
        var directIpv6 = CreateRelayBinding(
            snapshot,
            snapshot.Traffic.Ipv6,
            AddressFamily.InterNetworkV6);
        var campusInternalIpv4 = CreateRelayBinding(
            snapshot,
            snapshot.Traffic.CampusInternalIpv4,
            AddressFamily.InterNetwork);
        var campusInternalPrefixes = GetCampusInternalIpv4Prefixes(snapshot, settings);
        var relay = new RelaySessionConfigurationDocument
        {
            SchemaVersion = 1,
            Listen = new RelayListenerConfigurationDocument
            {
                Address = IPAddress.Loopback.ToString(),
                Port = relayPort,
            },
            Authentication = new RelayAuthenticationConfigurationDocument
            {
                Username = credential.Username,
                Password = credential.Password,
            },
            DnsBroker = new RelayDnsBrokerConfigurationDocument
            {
                Address = IPAddress.Loopback.ToString(),
                Port = brokerPort,
            },
            Policy = new RelayPolicyConfigurationDocument
            {
                Generation = snapshot.Generation,
                Enabled = directIpv4 is not null
                    || directIpv6 is not null
                    || campusInternalIpv4 is not null,
                IPv4 = directIpv4,
                IPv6 = directIpv6,
                CampusInternalIPv4 = campusInternalIpv4,
                CampusInternalIPv4Prefixes = campusInternalPrefixes,
            },
        };
        var mobileName = snapshot.Network.SelectedMobileInterface?
            .Facts.Snapshot.FriendlyName
            ?? snapshot.Network.SelectedCampusInterface?.Facts.Snapshot.FriendlyName
            ?? throw new InvalidOperationException(
                "No selected egress interface exists for the v2rayN patch.");
        Directory.CreateDirectory(_sessionDirectory);
        var prefix = $"session-{snapshot.Generation}-{Guid.NewGuid():N}";
        return new RuntimeConfigurationPlan(
            snapshot.Generation,
            brokerPort,
            relayPort,
            credential.Username,
            credential.Password,
            mobileName,
            broker,
            relay,
            Path.Combine(_sessionDirectory, prefix + "-dns.json"),
            Path.Combine(_sessionDirectory, prefix + "-relay.json"),
            interactive.UserSid);
    }

    private static CampusDnsConfigurationDocument? CreateCampusDns(
        PolicySnapshot snapshot)
    {
        var campus = snapshot.Network.SelectedCampusInterface;
        if (campus is null)
        {
            return null;
        }

        var ipv4Source = campus.Facts.Snapshot.Ipv4Addresses
            .Select(IPAddress.Parse)
            .FirstOrDefault(static address => !IPAddress.IsLoopback(address));
        var ipv6Source = campus.Facts.Snapshot.Ipv6Addresses
            .Select(IPAddress.Parse)
            .FirstOrDefault(static address =>
                !IPAddress.IsLoopback(address) && !address.IsIPv6LinkLocal);
        var source = ipv4Source ?? ipv6Source;
        if (source is null)
        {
            return null;
        }

        var servers = campus.Facts.Snapshot.DhcpDnsServers
            .Select(IPAddress.Parse)
            .Where(address => address.AddressFamily == source.AddressFamily)
            .Select(static address => address.ToString())
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        if (servers.Length == 0)
        {
            return null;
        }

        return new CampusDnsConfigurationDocument
        {
            Servers = servers,
            SourceAddress = source.ToString(),
            InterfaceIndex = source.AddressFamily == AddressFamily.InterNetwork
                ? checked((int)campus.Id.Ipv4IfIndex)
                : checked((int)campus.Id.Ipv6IfIndex),
        };
    }

    private static ExternalDnsConfigurationDocument CreateExternalDns(
        PolicySnapshot snapshot,
        DuskFlowFenceSettings settings)
    {
        var action = snapshot.Traffic.ExternalDns.Action;
        if (action is TrafficAction.ReturnServFail or TrafficAction.Block)
        {
            return new ExternalDnsConfigurationDocument
            {
                Egress = ExternalDnsEgress.Disabled.ToString(),
            };
        }

        var profile = settings.ExternalDoh
            ?? throw new InvalidOperationException(
                "An external DoH profile is required for an enabled DNS path.");
        var target = action switch
        {
            TrafficAction.UseMobileDoh => snapshot.Network.SelectedMobileInterface,
            TrafficAction.UseCampusDoh => snapshot.Network.SelectedCampusInterface,
            _ => throw new InvalidOperationException(
                "The policy contains an unsupported external DNS action."),
        } ?? throw new InvalidOperationException(
            "The external DNS egress interface is unavailable.");
        var source = target.Facts.Snapshot.Ipv4Addresses
            .Select(IPAddress.Parse)
            .FirstOrDefault(static address => !IPAddress.IsLoopback(address))
            ?? target.Facts.Snapshot.Ipv6Addresses
                .Select(IPAddress.Parse)
                .FirstOrDefault(static address =>
                    !IPAddress.IsLoopback(address) && !address.IsIPv6LinkLocal)
            ?? throw new InvalidOperationException(
                "The external DNS egress has no usable source address.");
        var bootstrap = profile.BootstrapAddresses
            .Select(IPAddress.Parse)
            .Where(address => address.AddressFamily == source.AddressFamily)
            .Select(static address => address.ToString())
            .ToArray();
        if (bootstrap.Length == 0)
        {
            throw new InvalidOperationException(
                "The DoH bootstrap addresses do not match the selected egress family.");
        }

        return new ExternalDnsConfigurationDocument
        {
            Egress = action == TrafficAction.UseMobileDoh
                ? ExternalDnsEgress.Mobile.ToString()
                : ExternalDnsEgress.CampusOverride.ToString(),
            SourceAddress = source.ToString(),
            InterfaceIndex = source.AddressFamily == AddressFamily.InterNetwork
                ? checked((int)target.Id.Ipv4IfIndex)
                : checked((int)target.Id.Ipv6IfIndex),
            Doh = new DohConfigurationDocument
            {
                Uri = profile.Endpoint,
                BootstrapAddresses = bootstrap,
                TlsHostName = profile.TlsHostName,
                CertificateValidationRequired = true,
            },
        };
    }

    private static RelayBindingConfigurationDocument? CreateRelayBinding(
        PolicySnapshot snapshot,
        TrafficDecision decision,
        AddressFamily family)
    {
        if (decision.Action is TrafficAction.Block
            or TrafficAction.ReturnServFail
            or TrafficAction.Baseline
            or TrafficAction.NotApplicable)
        {
            return null;
        }

        if (decision.InterfaceId is not { } id)
        {
            return null;
        }

        var target = snapshot.Network.Interfaces.FirstOrDefault(item => item.Id == id)
            ?? throw new InvalidOperationException(
                "The relay decision references an unknown interface.");
        var source = (family == AddressFamily.InterNetwork
                ? target.Facts.Snapshot.Ipv4Addresses
                : target.Facts.Snapshot.Ipv6Addresses)
            .Select(IPAddress.Parse)
            .FirstOrDefault(address => !IPAddress.IsLoopback(address)
                && (family != AddressFamily.InterNetworkV6 || !address.IsIPv6LinkLocal));
        if (source is null)
        {
            return null;
        }

        return new RelayBindingConfigurationDocument
        {
            InterfaceIndex = family == AddressFamily.InterNetwork
                ? checked((int)id.Ipv4IfIndex)
                : checked((int)id.Ipv6IfIndex),
            SourceAddress = source.ToString(),
        };
    }

    private static int AllocateLoopbackPort(int? excluding = null)
    {
        for (var attempt = 0; attempt < 8; attempt++)
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            if (port != excluding)
            {
                return port;
            }
        }

        throw new InvalidOperationException(
            "A unique loopback helper port could not be allocated.");
    }

    private static string[] GetCampusInternalIpv4Prefixes(
        PolicySnapshot snapshot,
        DuskFlowFenceSettings settings)
    {
        var prefixes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var prefix in settings.CampusIpv4Cidrs)
        {
            prefixes.Add(RelayIpv4Prefix.Parse(prefix).ToString());
        }

        foreach (var campus in snapshot.Network.CampusInterfaces)
        {
            foreach (var route in campus.Facts.Snapshot.Routes.Where(
                         static route => !route.IsDefaultRoute))
            {
                try
                {
                    prefixes.Add(RelayIpv4Prefix.Parse(route.DestinationPrefix).ToString());
                }
                catch (ArgumentException)
                {
                    // IPv6 and malformed inventory routes are never promoted to
                    // the campus-internal IPv4 allowlist.
                }
            }

            foreach (var dnsAddress in campus.Facts.Snapshot.DhcpDnsServers)
            {
                if (IPAddress.TryParse(dnsAddress, out var parsed)
                    && parsed.AddressFamily == AddressFamily.InterNetwork)
                {
                    prefixes.Add($"{parsed}/32");
                }
            }
        }

        var probe = new Uri(settings.CampusProbeUri, UriKind.Absolute);
        if (IPAddress.TryParse(probe.Host, out var probeAddress)
            && probeAddress.AddressFamily == AddressFamily.InterNetwork)
        {
            prefixes.Add($"{probeAddress}/32");
        }

        return prefixes.Order(StringComparer.Ordinal).ToArray();
    }
}
