using System.Collections.Immutable;
using System.Text.Json.Nodes;
using DuskFlowFence.V2rayN.Abstractions;

namespace DuskFlowFence.V2rayN.V7;

internal static class SingBoxConfigurationTransformer
{
    private const string BrokerDnsTag = "duskflowfence-dns";

    private static readonly HashSet<string> PhysicalProxyTypes = new(StringComparer.Ordinal)
    {
        "anytls",
        "http",
        "hysteria",
        "hysteria2",
        "mieru",
        "naive",
        "shadowtls",
        "shadowsocks",
        "socks",
        "ssh",
        "tor",
        "trojan",
        "tuic",
        "vless",
        "vmess",
        "wireguard",
    };

    private static readonly HashSet<string> PassiveTypes = new(StringComparer.Ordinal)
    {
        "block",
        "dns",
    };

    private static readonly HashSet<string> GroupTypes = new(StringComparer.Ordinal)
    {
        "selector",
        "urltest",
    };

    public static V2rayNConfigPatchResult Transform(
        JsonObject root,
        V2rayNConfigPatchRequest request,
        string originalHash,
        SupportedV2rayNVersion supportedVersion)
    {
        var diagnostics = ImmutableArray.CreateBuilder<ConfigurationDiagnostic>();
        if (root["inbounds"] is not JsonArray inbounds
            || root["outbounds"] is not JsonArray outbounds
            || root["route"] is not JsonObject route
            || root["dns"] is not JsonObject dns)
        {
            diagnostics.Add(Unsupported(
                "The sing-box configuration is missing a required inbounds, outbounds, route, or dns object.",
                "$"));
            return Failure();
        }

        if (root["endpoints"] is not null
            && root["endpoints"] is not JsonArray { Count: 0 })
        {
            diagnostics.Add(Unsupported(
                "sing-box endpoint objects can create additional physical connections and are not supported by this adapter profile.",
                "$.endpoints"));
        }

        if (dns["servers"] is not JsonArray || dns["rules"] is not JsonArray)
        {
            diagnostics.Add(Unsupported(
                "The sing-box dns.servers and dns.rules properties must be arrays.",
                "$.dns"));
        }
        else
        {
            ValidateDnsShape(dns, diagnostics);
        }

        var tunInbound = FindTunInbound(inbounds, diagnostics);
        var outboundMap = new Dictionary<string, OutboundNode>(StringComparer.Ordinal);
        var physicalOutbounds = new List<OutboundNode>();
        OutboundNode? directOutbound = null;

        for (var index = 0; index < outbounds.Count; index++)
        {
            var path = $"$.outbounds[{index}]";
            if (outbounds[index] is not JsonObject outbound)
            {
                diagnostics.Add(Unsupported("Every sing-box outbound must be an object.", path));
                continue;
            }

            var type = TransformationUtilities.GetString(outbound["type"]);
            var tag = TransformationUtilities.GetString(outbound["tag"]);
            if (string.IsNullOrWhiteSpace(type) || string.IsNullOrWhiteSpace(tag))
            {
                diagnostics.Add(Unsupported("Every sing-box outbound requires a type and tag.", path));
                continue;
            }

            if (!outboundMap.TryAdd(tag, new OutboundNode(outbound, index, tag, type)))
            {
                diagnostics.Add(Unsupported("Outbound tags must be unique.", $"{path}.tag"));
                continue;
            }

            var node = outboundMap[tag];
            if (IsPreSocksTag(tag))
            {
                diagnostics.Add(Unsupported(
                    "A pre-socks topology was detected and is not supported by the first-version adapter.",
                    $"{path}.tag"));
            }

            if (type.Equals("direct", StringComparison.Ordinal))
            {
                if (!tag.Equals("direct", StringComparison.Ordinal) || directOutbound is not null)
                {
                    diagnostics.Add(Unsupported(
                        "The standard profile requires exactly one direct outbound tagged 'direct'.",
                        path));
                    continue;
                }

                directOutbound = node;
                if (outbound["detour"] is not null
                    || outbound["bind_interface"] is not null
                    || HasCustomSourceBinding(outbound))
                {
                    diagnostics.Add(Unsupported(
                        "A custom direct detour or binding is outside the standard relay-replacement profile.",
                        path));
                }

                continue;
            }

            if (PassiveTypes.Contains(type))
            {
                if (outbound["detour"] is not null)
                {
                    diagnostics.Add(Unsupported(
                        "Passive block and dns outbounds cannot participate in detour chains.",
                        $"{path}.detour"));
                }

                if (outbound["bind_interface"] is not null)
                {
                    diagnostics.Add(Unsupported(
                        "selector and urltest outbounds cannot carry physical interface bindings.",
                        $"{path}.bind_interface"));
                }

                continue;
            }

            if (GroupTypes.Contains(type))
            {
                if (outbound["outbounds"] is not JsonArray { Count: > 0 })
                {
                    diagnostics.Add(Unsupported(
                        "selector and urltest outbounds require a non-empty outbounds list.",
                        $"{path}.outbounds"));
                }

                if (outbound["detour"] is not null)
                {
                    diagnostics.Add(Unsupported(
                        "selector and urltest outbounds cannot be detour leaves.",
                        $"{path}.detour"));
                }

                continue;
            }

            if (!PhysicalProxyTypes.Contains(type))
            {
                diagnostics.Add(Unsupported(
                    $"sing-box outbound type '{type}' is not in this adapter's tested topology set.",
                    $"{path}.type"));
                continue;
            }

            if (TransformationUtilities.IsLoopbackHost(
                    TransformationUtilities.GetString(outbound["server"])))
            {
                diagnostics.Add(Unsupported(
                    "An existing loopback proxy outbound is treated as an unsupported pre-socks topology.",
                    $"{path}.server"));
            }

            if (!HasRecognizableRemoteEndpoint(outbound))
            {
                diagnostics.Add(Unsupported(
                    "The physical proxy outbound does not contain a recognizable non-loopback remote endpoint.",
                    path));
            }

            if (outbound["detour"] is not null
                && string.IsNullOrWhiteSpace(
                    TransformationUtilities.GetString(outbound["detour"])))
            {
                diagnostics.Add(Unsupported(
                    "detour must be a non-empty outbound tag when present.",
                    $"{path}.detour"));
            }

            if (HasCustomSourceBinding(outbound))
            {
                diagnostics.Add(Unsupported(
                    "Custom source-address, network-namespace, or routing-mark bindings conflict with deterministic mobile interface binding.",
                    path));
            }

            if (!HasSupportedDomainResolver(outbound))
            {
                diagnostics.Add(Unsupported(
                    "A proxy domain_resolver must be a server tag or a resolver object.",
                    $"{path}.domain_resolver"));
            }

            physicalOutbounds.Add(node);
        }

        if (directOutbound is null)
        {
            diagnostics.Add(Unsupported(
                "The standard sing-box direct outbound tagged 'direct' was not found.",
                "$.outbounds"));
        }

        if (physicalOutbounds.Count == 0)
        {
            diagnostics.Add(Unsupported(
                "No physical sing-box proxy outbound was found.",
                "$.outbounds"));
        }

        ValidateOutboundGraph(outboundMap, physicalOutbounds, diagnostics);
        ValidateRouteReferences(route, outboundMap, diagnostics);
        if (tunInbound is null || directOutbound is null || diagnostics.Count > 0)
        {
            return Failure();
        }

        var routeRulesBefore = route["rules"]?.DeepClone();
        outbounds[directOutbound.Index] = BuildRelayOutbound(request.DirectRelay);
        foreach (var physical in physicalOutbounds)
        {
            var detour = TransformationUtilities.GetString(physical.Json["detour"]);
            if (string.IsNullOrWhiteSpace(detour))
            {
                physical.Json["bind_interface"] = request.MobileInterfaceName;
            }
            else
            {
                physical.Json.Remove("bind_interface");
            }

            SetOutboundDomainResolver(physical.Json);
        }

        route["auto_detect_interface"] = false;
        route["default_interface"] = request.MobileInterfaceName;
        SetDefaultDomainResolver(route);
        PatchDns(dns, request.DnsBroker);

        if (!JsonNode.DeepEquals(routeRulesBefore, route["rules"])
            || !ValidatePatchedConfiguration(
                outbounds,
                tunInbound,
                route,
                dns,
                physicalOutbounds,
                request,
                diagnostics))
        {
            if (!JsonNode.DeepEquals(routeRulesBefore, route["rules"]))
            {
                diagnostics.Add(TransformationUtilities.Error(
                    V2rayNDiagnosticCodes.ValidationFailed,
                    "sing-box route rules changed during transformation.",
                    "$.route.rules"));
            }

            return Failure();
        }

        var patchedJson = TransformationUtilities.Serialize(root);
        diagnostics.Add(new ConfigurationDiagnostic(
            V2rayNDiagnosticCodes.ConfigurationPatched,
            ConfigurationDiagnosticSeverity.Information,
            "sing-box runtime configuration was patched and validated without modifying the source configuration."));
        return new V2rayNConfigPatchResult(
            true,
            V2rayNCoreType.SingBox,
            patchedJson,
            originalHash,
            TransformationUtilities.Sha256(patchedJson),
            supportedVersion.SchemaId,
            new ConfigurationTopology(
                TransformationUtilities.GetString(tunInbound["tag"])!,
                "direct",
                physicalOutbounds.Select(item => item.Tag).ToImmutableArray()),
            diagnostics.ToImmutable());

        V2rayNConfigPatchResult Failure() => TransformationUtilities.Failure(
            V2rayNCoreType.SingBox,
            originalHash,
            diagnostics);
    }

    private static JsonObject? FindTunInbound(
        JsonArray inbounds,
        ImmutableArray<ConfigurationDiagnostic>.Builder diagnostics)
    {
        JsonObject? tunInbound = null;
        for (var index = 0; index < inbounds.Count; index++)
        {
            if (inbounds[index] is not JsonObject inbound)
            {
                diagnostics.Add(Unsupported(
                    "Every sing-box inbound must be an object.",
                    $"$.inbounds[{index}]"));
                continue;
            }

            var tag = TransformationUtilities.GetString(inbound["tag"]);
            if (IsPreSocksTag(tag))
            {
                diagnostics.Add(Unsupported(
                    "A pre-socks inbound was detected and is not supported.",
                    $"$.inbounds[{index}].tag"));
            }

            if (!"tun".Equals(
                    TransformationUtilities.GetString(inbound["type"]),
                    StringComparison.Ordinal))
            {
                continue;
            }

            var autoRouteIsTrue = inbound["auto_route"] is JsonValue value
                && value.TryGetValue<bool>(out var autoRoute)
                && autoRoute;
            if (tunInbound is not null
                || !"tun".Equals(tag, StringComparison.Ordinal)
                || !"singbox_tun".Equals(
                    TransformationUtilities.GetString(inbound["interface_name"]),
                    StringComparison.Ordinal)
                || !autoRouteIsTrue)
            {
                diagnostics.Add(Unsupported(
                    "The sing-box profile requires exactly one standard singbox_tun inbound with auto_route enabled.",
                    $"$.inbounds[{index}]"));
                continue;
            }

            tunInbound = inbound;
        }

        if (tunInbound is null)
        {
            diagnostics.Add(Unsupported(
                "A standard sing-box TUN inbound was not found.",
                "$.inbounds"));
        }

        return tunInbound;
    }

    private static void ValidateOutboundGraph(
        IReadOnlyDictionary<string, OutboundNode> outboundMap,
        IReadOnlyList<OutboundNode> physicalOutbounds,
        ImmutableArray<ConfigurationDiagnostic>.Builder diagnostics)
    {
        foreach (var node in outboundMap.Values)
        {
            if (GroupTypes.Contains(node.Type)
                && node.Json["outbounds"] is JsonArray members)
            {
                for (var index = 0; index < members.Count; index++)
                {
                    var member = TransformationUtilities.GetString(members[index]);
                    if (string.IsNullOrWhiteSpace(member) || !outboundMap.ContainsKey(member))
                    {
                        diagnostics.Add(Unsupported(
                            "A selector or urltest member refers to an unknown outbound tag.",
                            $"$.outbounds[{node.Index}].outbounds[{index}]"));
                    }
                }
            }
        }

        foreach (var group in outboundMap.Values.Where(node => GroupTypes.Contains(node.Type)))
        {
            ValidateGroup(group, new HashSet<string>(StringComparer.Ordinal));
        }

        foreach (var physical in physicalOutbounds)
        {
            var current = physical;
            var visited = new HashSet<string>(StringComparer.Ordinal);
            while (true)
            {
                if (!visited.Add(current.Tag))
                {
                    diagnostics.Add(Unsupported(
                        "A sing-box detour cycle was detected.",
                        $"$.outbounds[{physical.Index}].detour"));
                    break;
                }

                var detour = TransformationUtilities.GetString(current.Json["detour"]);
                if (string.IsNullOrWhiteSpace(detour))
                {
                    if (!PhysicalProxyTypes.Contains(current.Type))
                    {
                        diagnostics.Add(Unsupported(
                            "A physical proxy detour chain does not terminate at a bindable physical outbound.",
                            $"$.outbounds[{physical.Index}].detour"));
                    }

                    break;
                }

                if (!outboundMap.TryGetValue(detour, out var next))
                {
                    diagnostics.Add(Unsupported(
                        "A sing-box detour refers to an unknown outbound tag.",
                        $"$.outbounds[{current.Index}].detour"));
                    break;
                }

                current = next;
            }
        }

        return;

        void ValidateGroup(OutboundNode group, HashSet<string> visiting)
        {
            if (!visiting.Add(group.Tag))
            {
                diagnostics.Add(Unsupported(
                    "A selector or urltest reference cycle was detected.",
                    $"$.outbounds[{group.Index}].outbounds"));
                return;
            }

            if (group.Json["outbounds"] is JsonArray members)
            {
                foreach (var memberNode in members)
                {
                    var member = TransformationUtilities.GetString(memberNode);
                    if (member is not null
                        && outboundMap.TryGetValue(member, out var target)
                        && GroupTypes.Contains(target.Type))
                    {
                        ValidateGroup(target, visiting);
                    }
                }
            }

            visiting.Remove(group.Tag);
        }
    }

    private static void ValidateRouteReferences(
        JsonObject route,
        IReadOnlyDictionary<string, OutboundNode> outboundMap,
        ImmutableArray<ConfigurationDiagnostic>.Builder diagnostics)
    {
        var final = TransformationUtilities.GetString(route["final"]);
        if (string.IsNullOrWhiteSpace(final) || !outboundMap.ContainsKey(final))
        {
            diagnostics.Add(Unsupported(
                "route.final must reference a known outbound tag.",
                "$.route.final"));
        }

        ValidateRules(route["rules"], "$.route.rules");
        return;

        void ValidateRules(JsonNode? rulesNode, string path)
        {
            if (rulesNode is not JsonArray rules)
            {
                diagnostics.Add(Unsupported("route.rules must be an array.", path));
                return;
            }

            for (var index = 0; index < rules.Count; index++)
            {
                if (rules[index] is not JsonObject rule)
                {
                    diagnostics.Add(Unsupported("Every route rule must be an object.", $"{path}[{index}]"));
                    continue;
                }

                var outbound = TransformationUtilities.GetString(rule["outbound"]);
                if (!string.IsNullOrWhiteSpace(outbound) && !outboundMap.ContainsKey(outbound))
                {
                    diagnostics.Add(Unsupported(
                        "A route rule refers to an unknown outbound tag.",
                        $"{path}[{index}].outbound"));
                }

                if (rule["rules"] is not null)
                {
                    ValidateRules(rule["rules"], $"{path}[{index}].rules");
                }
            }
        }
    }

    private static bool HasCustomSourceBinding(JsonObject outbound) =>
        outbound["inet4_bind_address"] is not null
        || outbound["inet6_bind_address"] is not null
        || outbound["netns"] is not null
        || outbound["routing_mark"] is not null;

    private static bool HasRecognizableRemoteEndpoint(JsonObject outbound)
    {
        var server = TransformationUtilities.GetString(outbound["server"]);
        if (!string.IsNullOrWhiteSpace(server))
        {
            return !TransformationUtilities.IsLoopbackHost(server);
        }

        var realmUrl = outbound["realm"] is JsonObject realm
            ? TransformationUtilities.GetString(realm["server_url"])
            : null;
        return Uri.TryCreate(realmUrl, UriKind.Absolute, out var uri)
            && !string.IsNullOrWhiteSpace(uri.Host)
            && !TransformationUtilities.IsLoopbackHost(uri.Host);
    }

    private static bool HasSupportedDomainResolver(JsonObject outbound)
    {
        var resolver = outbound["domain_resolver"];
        return resolver is null
            || TransformationUtilities.GetString(resolver) is not null
            || resolver is JsonObject;
    }

    private static void SetOutboundDomainResolver(JsonObject outbound)
    {
        if (outbound["domain_resolver"] is JsonObject resolver)
        {
            resolver["server"] = BrokerDnsTag;
            return;
        }

        if (outbound["domain_resolver"] is JsonValue)
        {
            outbound["domain_resolver"] = BrokerDnsTag;
        }
    }

    private static JsonObject BuildRelayOutbound(Socks5RelayEndpoint endpoint) =>
        new()
        {
            ["type"] = "socks",
            ["tag"] = "direct",
            ["server"] = endpoint.Address,
            ["server_port"] = endpoint.Port,
            ["version"] = "5",
            ["username"] = endpoint.Username,
            ["password"] = endpoint.Password,
        };

    private static void SetDefaultDomainResolver(JsonObject route)
    {
        var resolver = route["default_domain_resolver"] as JsonObject ?? new JsonObject();
        resolver["server"] = BrokerDnsTag;
        route["default_domain_resolver"] = resolver;
    }

    private static void PatchDns(JsonObject dns, DnsBrokerEndpoint endpoint)
    {
        var originalServers = dns["servers"]!.AsArray();
        var localServerTags = new HashSet<string>(StringComparer.Ordinal);
        var patchedServers = new JsonArray(
            new JsonObject
            {
                ["type"] = "udp",
                ["tag"] = BrokerDnsTag,
                ["server"] = endpoint.Address,
                ["server_port"] = endpoint.Port,
            });
        foreach (var server in originalServers.OfType<JsonObject>())
        {
            var type = TransformationUtilities.GetString(server["type"]);
            var tag = TransformationUtilities.GetString(server["tag"]);
            if (type is not ("hosts" or "fakeip") || string.IsNullOrWhiteSpace(tag))
            {
                continue;
            }

            localServerTags.Add(tag);
            patchedServers.Add(server.DeepClone());
        }

        RewriteDnsRules(dns["rules"], localServerTags);
        dns["servers"] = patchedServers;
        dns["final"] = BrokerDnsTag;
    }

    private static void ValidateDnsShape(
        JsonObject dns,
        ImmutableArray<ConfigurationDiagnostic>.Builder diagnostics)
    {
        var tags = new HashSet<string>(StringComparer.Ordinal);
        var servers = dns["servers"]!.AsArray();
        for (var index = 0; index < servers.Count; index++)
        {
            if (servers[index] is not JsonObject server)
            {
                diagnostics.Add(Unsupported(
                    "Every DNS server must be an object.",
                    $"$.dns.servers[{index}]"));
                continue;
            }

            var type = TransformationUtilities.GetString(server["type"]);
            var tag = TransformationUtilities.GetString(server["tag"]);
            if (string.IsNullOrWhiteSpace(type)
                || string.IsNullOrWhiteSpace(tag)
                || !tags.Add(tag)
                || tag.Equals(BrokerDnsTag, StringComparison.Ordinal))
            {
                diagnostics.Add(Unsupported(
                    "Every DNS server needs a unique type and tag that does not use the reserved Broker tag.",
                    $"$.dns.servers[{index}]"));
                continue;
            }

            if ((type is "hosts" or "fakeip")
                && (server["detour"] is not null
                    || server["bind_interface"] is not null
                    || server["server"] is not null))
            {
                diagnostics.Add(Unsupported(
                    "A local-only hosts or fakeip DNS server cannot contain network dial fields.",
                    $"$.dns.servers[{index}]"));
            }
        }

        ValidateRules(dns["rules"], "$.dns.rules");
        return;

        void ValidateRules(JsonNode? rulesNode, string path)
        {
            if (rulesNode is not JsonArray rules)
            {
                diagnostics.Add(Unsupported("Nested DNS rules must be an array.", path));
                return;
            }

            for (var index = 0; index < rules.Count; index++)
            {
                if (rules[index] is not JsonObject rule)
                {
                    diagnostics.Add(Unsupported("Every DNS rule must be an object.", $"{path}[{index}]"));
                    continue;
                }

                if (rule["server"] is not null
                    && TransformationUtilities.GetString(rule["server"]) is null)
                {
                    diagnostics.Add(Unsupported(
                        "A DNS rule server reference must be a string.",
                        $"{path}[{index}].server"));
                }

                if (rule["rules"] is not null)
                {
                    ValidateRules(rule["rules"], $"{path}[{index}].rules");
                }
            }
        }
    }

    private static void RewriteDnsRules(JsonNode? rulesNode, HashSet<string> localServerTags)
    {
        if (rulesNode is not JsonArray rules)
        {
            return;
        }

        foreach (var rule in rules.OfType<JsonObject>())
        {
            var server = TransformationUtilities.GetString(rule["server"]);
            if (!string.IsNullOrWhiteSpace(server) && !localServerTags.Contains(server))
            {
                rule["server"] = BrokerDnsTag;
            }

            RewriteDnsRules(rule["rules"], localServerTags);
        }
    }

    private static bool ValidatePatchedConfiguration(
        JsonArray outbounds,
        JsonObject tunInbound,
        JsonObject route,
        JsonObject dns,
        IReadOnlyList<OutboundNode> physicalOutbounds,
        V2rayNConfigPatchRequest request,
        ImmutableArray<ConfigurationDiagnostic>.Builder diagnostics)
    {
        var direct = outbounds
            .OfType<JsonObject>()
            .SingleOrDefault(outbound =>
                "direct".Equals(
                    TransformationUtilities.GetString(outbound["tag"]),
                    StringComparison.Ordinal));
        var relayIsValid = direct is not null
            && "socks".Equals(
                TransformationUtilities.GetString(direct["type"]),
                StringComparison.Ordinal)
            && request.DirectRelay.Address.Equals(
                TransformationUtilities.GetString(direct["server"]),
                StringComparison.Ordinal)
            && direct["server_port"]?.GetValue<int>() == request.DirectRelay.Port
            && direct["bind_interface"] is null
            && direct["detour"] is null;
        if (!relayIsValid)
        {
            diagnostics.Add(TransformationUtilities.Error(
                V2rayNDiagnosticCodes.ValidationFailed,
                "The sing-box direct outbound did not validate as an unbound loopback SOCKS5 relay.",
                "$.outbounds"));
        }

        foreach (var physical in physicalOutbounds)
        {
            var detour = TransformationUtilities.GetString(physical.Json["detour"]);
            var binding = TransformationUtilities.GetString(physical.Json["bind_interface"]);
            var valid = string.IsNullOrWhiteSpace(detour)
                ? request.MobileInterfaceName.Equals(binding, StringComparison.Ordinal)
                : binding is null;
            if (!valid)
            {
                diagnostics.Add(TransformationUtilities.Error(
                    V2rayNDiagnosticCodes.ValidationFailed,
                    "A physical sing-box proxy outbound has an invalid interface binding for its detour role.",
                    $"$.outbounds[{physical.Index}]"));
            }
        }

        var routeIsBound = route["auto_detect_interface"] is JsonValue autoDetectValue
            && autoDetectValue.TryGetValue<bool>(out var autoDetect)
            && !autoDetect
            && request.MobileInterfaceName.Equals(
                TransformationUtilities.GetString(route["default_interface"]),
                StringComparison.Ordinal);
        var dnsServer = dns["servers"]?[0] as JsonObject;
        var dnsIsLocal = dns["servers"] is JsonArray { Count: > 0 } dnsServers
            && dns["rules"] is JsonArray
            && BrokerDnsTag.Equals(
                TransformationUtilities.GetString(dns["final"]),
                StringComparison.Ordinal)
            && request.DnsBroker.Address.Equals(
                TransformationUtilities.GetString(dnsServer?["server"]),
                StringComparison.Ordinal)
            && dnsServer?["server_port"]?.GetValue<int>() == request.DnsBroker.Port
            && dnsServer?["bind_interface"] is null
            && dnsServers
                .Skip(1)
                .OfType<JsonObject>()
                .All(server => TransformationUtilities.GetString(server["type"]) is "hosts" or "fakeip");
        var tunIsStandard = "tun".Equals(
            TransformationUtilities.GetString(tunInbound["type"]),
            StringComparison.Ordinal);
        if (!routeIsBound || !dnsIsLocal || !tunIsStandard)
        {
            diagnostics.Add(TransformationUtilities.Error(
                V2rayNDiagnosticCodes.ValidationFailed,
                "The sing-box route default interface, TUN inbound, or DNS Broker endpoint failed validation.",
                "$"));
        }

        return diagnostics.All(item => item.Severity != ConfigurationDiagnosticSeverity.Error);
    }

    private static bool IsPreSocksTag(string? tag) => tag is not null
        && (tag.Contains("pre-socks", StringComparison.OrdinalIgnoreCase)
            || tag.Contains("pre_socks", StringComparison.OrdinalIgnoreCase));

    private static ConfigurationDiagnostic Unsupported(string message, string path) =>
        TransformationUtilities.Error(
            V2rayNDiagnosticCodes.UnsupportedTopology,
            message,
            path);

    private sealed record OutboundNode(JsonObject Json, int Index, string Tag, string Type);
}
