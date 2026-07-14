using System.Collections.Immutable;
using System.Text.Json.Nodes;
using DuskFlowFence.V2rayN.Abstractions;

namespace DuskFlowFence.V2rayN.V7;

internal static class XrayConfigurationTransformer
{
    private static readonly HashSet<string> ProxyProtocols = new(StringComparer.Ordinal)
    {
        "http",
        "hysteria2",
        "shadowsocks",
        "socks",
        "trojan",
        "vless",
        "vmess",
        "wireguard",
    };

    private static readonly HashSet<string> PassiveProtocols = new(StringComparer.Ordinal)
    {
        "blackhole",
        "dns",
        "loopback",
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
            || root["routing"] is not JsonObject routing
            || root["dns"] is not JsonObject dns)
        {
            diagnostics.Add(Unsupported(
                "The Xray configuration is missing a required inbounds, outbounds, routing, or dns object.",
                "$"));
            return Failure();
        }

        if (routing["rules"] is not JsonArray)
        {
            diagnostics.Add(Unsupported(
                "Xray routing.rules must be an array.",
                "$.routing.rules"));
        }

        if ((routing["balancers"] is not null
             && routing["balancers"] is not JsonArray { Count: 0 })
            || root["observatory"] is not null
            || root["burstObservatory"] is not null)
        {
            diagnostics.Add(Unsupported(
                "Balancer and observatory topologies are outside the standard single-active-node profile.",
                "$.routing"));
        }

        if (TransformationUtilities.ContainsNonEmptyProperty(root, "dialerProxy")
            || TransformationUtilities.ContainsNonEmptyProperty(root, "proxySettings"))
        {
            diagnostics.Add(Unsupported(
                "Xray dialerProxy and proxySettings chains cannot be proven safe by the first-version adapter.",
                "$"));
        }

        var tunInbound = FindTunInbound(inbounds, diagnostics);
        var directIndex = -1;
        JsonObject? directOutbound = null;
        var proxyOutbounds = new List<(JsonObject Outbound, int Index, string Tag)>();
        var outboundTags = new HashSet<string>(StringComparer.Ordinal);

        for (var index = 0; index < outbounds.Count; index++)
        {
            var path = $"$.outbounds[{index}]";
            if (outbounds[index] is not JsonObject outbound)
            {
                diagnostics.Add(Unsupported("Every Xray outbound must be an object.", path));
                continue;
            }

            var protocol = TransformationUtilities.GetString(outbound["protocol"]);
            var tag = TransformationUtilities.GetString(outbound["tag"]);
            if (string.IsNullOrWhiteSpace(protocol) || string.IsNullOrWhiteSpace(tag))
            {
                diagnostics.Add(Unsupported("Every Xray outbound requires a protocol and tag.", path));
                continue;
            }

            if (!outboundTags.Add(tag))
            {
                diagnostics.Add(Unsupported("Outbound tags must be unique.", $"{path}.tag"));
                continue;
            }

            if (IsPreSocksTag(tag))
            {
                diagnostics.Add(Unsupported(
                    "A pre-socks topology was detected and is not supported by the first-version adapter.",
                    $"{path}.tag"));
            }

            if (protocol.Equals("freedom", StringComparison.Ordinal))
            {
                if (!tag.Equals("direct", StringComparison.Ordinal) || directOutbound is not null)
                {
                    diagnostics.Add(Unsupported(
                        "The standard profile requires exactly one freedom outbound tagged 'direct'.",
                        path));
                    continue;
                }

                directOutbound = outbound;
                directIndex = index;
                if (outbound["streamSettings"] is JsonObject { Count: > 0 }
                    || outbound["mux"] is JsonObject { Count: > 0 }
                    || !string.IsNullOrWhiteSpace(
                        TransformationUtilities.GetString(outbound["sendThrough"])))
                {
                    diagnostics.Add(Unsupported(
                        "A custom direct stream, mux, or source binding is outside the standard relay-replacement profile.",
                        path));
                }

                continue;
            }

            if (PassiveProtocols.Contains(protocol))
            {
                continue;
            }

            if (!ProxyProtocols.Contains(protocol))
            {
                diagnostics.Add(Unsupported(
                    $"Xray outbound protocol '{protocol}' is not in this adapter's tested topology set.",
                    $"{path}.protocol"));
                continue;
            }

            if (!tag.Equals("proxy", StringComparison.Ordinal))
            {
                diagnostics.Add(Unsupported(
                    "The standard single-active-node profile requires the physical proxy outbound to be tagged 'proxy'.",
                    $"{path}.tag"));
            }

            if (!HasOneNonLoopbackServer(outbound))
            {
                diagnostics.Add(Unsupported(
                    "The physical proxy outbound does not contain one recognizable non-loopback server endpoint.",
                    $"{path}.settings"));
            }

            if (!string.IsNullOrWhiteSpace(TransformationUtilities.GetString(outbound["sendThrough"])))
            {
                diagnostics.Add(Unsupported(
                    "A custom sendThrough source address conflicts with deterministic interface binding.",
                    $"{path}.sendThrough"));
            }

            if (!CanBindProxyOutbound(outbound, path, diagnostics))
            {
                continue;
            }

            proxyOutbounds.Add((outbound, index, tag));
        }

        if (directOutbound is null)
        {
            diagnostics.Add(Unsupported(
                "The standard Xray direct outbound tagged 'direct' was not found.",
                "$.outbounds"));
        }

        if (proxyOutbounds.Count != 1)
        {
            diagnostics.Add(Unsupported(
                "The standard Xray profile requires exactly one physical proxy outbound.",
                "$.outbounds"));
        }

        ValidateRoutingReferences(routing, outboundTags, diagnostics);

        if (tunInbound is null || diagnostics.Count > 0)
        {
            return Failure();
        }

        var routingRulesBefore = routing["rules"]?.DeepClone();
        var relayOutbound = BuildRelayOutbound(request.DirectRelay);
        outbounds[directIndex] = relayOutbound;

        foreach (var (outbound, _, _) in proxyOutbounds)
        {
            BindProxyOutbound(outbound, request.MobileInterfaceName);
        }

        var tunSettings = tunInbound["settings"]!.AsObject();
        tunSettings["autoOutboundsInterface"] = request.MobileInterfaceName;
        dns["servers"] = new JsonArray(
            new JsonObject
            {
                ["address"] = request.DnsBroker.Address,
                ["port"] = request.DnsBroker.Port,
            });

        if (!JsonNode.DeepEquals(routingRulesBefore, routing["rules"])
            || !ValidatePatchedConfiguration(
                outbounds,
                tunInbound,
                dns,
                proxyOutbounds,
                request,
                diagnostics))
        {
            if (!JsonNode.DeepEquals(routingRulesBefore, routing["rules"]))
            {
                diagnostics.Add(TransformationUtilities.Error(
                    V2rayNDiagnosticCodes.ValidationFailed,
                    "Xray routing rules changed during transformation.",
                    "$.routing.rules"));
            }

            return Failure();
        }

        var patchedJson = TransformationUtilities.Serialize(root);
        diagnostics.Add(new ConfigurationDiagnostic(
            V2rayNDiagnosticCodes.ConfigurationPatched,
            ConfigurationDiagnosticSeverity.Information,
            "Xray runtime configuration was patched and validated without modifying the source configuration."));
        return new V2rayNConfigPatchResult(
            true,
            V2rayNCoreType.Xray,
            patchedJson,
            originalHash,
            TransformationUtilities.Sha256(patchedJson),
            supportedVersion.SchemaId,
            new ConfigurationTopology(
                TransformationUtilities.GetString(tunInbound["tag"])!,
                "direct",
                proxyOutbounds.Select(item => item.Tag).ToImmutableArray()),
            diagnostics.ToImmutable());

        V2rayNConfigPatchResult Failure() => TransformationUtilities.Failure(
            V2rayNCoreType.Xray,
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
                    "Every Xray inbound must be an object.",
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
                    TransformationUtilities.GetString(inbound["protocol"]),
                    StringComparison.Ordinal))
            {
                continue;
            }

            if (tunInbound is not null
                || !"tun".Equals(tag, StringComparison.Ordinal)
                || inbound["settings"] is not JsonObject settings
                || !"xray_tun".Equals(
                    TransformationUtilities.GetString(settings["name"]),
                    StringComparison.Ordinal)
                || !TransformationUtilities.IsNonEmptyArray(settings["autoSystemRoutingTable"]))
            {
                diagnostics.Add(Unsupported(
                    "The Xray profile requires exactly one standard xray_tun inbound with automatic system routes.",
                    $"$.inbounds[{index}]"));
                continue;
            }

            tunInbound = inbound;
        }

        if (tunInbound is null)
        {
            diagnostics.Add(Unsupported(
                "A standard Xray TUN inbound was not found.",
                "$.inbounds"));
        }

        return tunInbound;
    }

    private static bool CanBindProxyOutbound(
        JsonObject outbound,
        string path,
        ImmutableArray<ConfigurationDiagnostic>.Builder diagnostics)
    {
        if (outbound["streamSettings"] is not null and not JsonObject)
        {
            diagnostics.Add(Unsupported(
                "streamSettings must be an object when present.",
                $"{path}.streamSettings"));
            return false;
        }

        var streamSettings = outbound["streamSettings"] as JsonObject;
        if (streamSettings?["sockopt"] is not null and not JsonObject)
        {
            diagnostics.Add(Unsupported(
                "streamSettings.sockopt must be an object when present.",
                $"{path}.streamSettings.sockopt"));
            return false;
        }

        if (!TryGetNestedObject(
                streamSettings,
                "xhttpSettings",
                $"{path}.streamSettings.xhttpSettings",
                diagnostics,
                out var xhttpSettings)
            || !TryGetNestedObject(
                xhttpSettings,
                "extra",
                $"{path}.streamSettings.xhttpSettings.extra",
                diagnostics,
                out var xhttpExtra)
            || !TryGetNestedObject(
                xhttpExtra,
                "downloadSettings",
                $"{path}.streamSettings.xhttpSettings.extra.downloadSettings",
                diagnostics,
                out var downloadSettings))
        {
            return false;
        }

        if (downloadSettings?["sockopt"] is not null and not JsonObject)
        {
            diagnostics.Add(Unsupported(
                "xhttp downloadSettings.sockopt must be an object when present.",
                $"{path}.streamSettings.xhttpSettings.extra.downloadSettings.sockopt"));
            return false;
        }

        if (!ValidateEchSocket(streamSettings, "tlsSettings", path, diagnostics)
            || !ValidateEchSocket(streamSettings, "realitySettings", path, diagnostics))
        {
            return false;
        }

        return true;
    }

    private static bool TryGetNestedObject(
        JsonObject? parent,
        string propertyName,
        string path,
        ImmutableArray<ConfigurationDiagnostic>.Builder diagnostics,
        out JsonObject? value)
    {
        value = null;
        if (parent is null || parent[propertyName] is null)
        {
            return true;
        }

        if (parent[propertyName] is JsonObject objectValue)
        {
            value = objectValue;
            return true;
        }

        diagnostics.Add(Unsupported($"{propertyName} must be an object when present.", path));
        return false;
    }

    private static bool ValidateEchSocket(
        JsonObject? streamSettings,
        string securityProperty,
        string path,
        ImmutableArray<ConfigurationDiagnostic>.Builder diagnostics)
    {
        if (!TryGetNestedObject(
                streamSettings,
                securityProperty,
                $"{path}.streamSettings.{securityProperty}",
                diagnostics,
                out var securitySettings))
        {
            return false;
        }

        if (securitySettings?["echSockopt"] is null or JsonObject)
        {
            return true;
        }

        diagnostics.Add(Unsupported(
            "echSockopt must be an object when present.",
            $"{path}.streamSettings.{securityProperty}.echSockopt"));
        return false;
    }

    private static void BindProxyOutbound(JsonObject outbound, string interfaceName)
    {
        var streamSettings = outbound["streamSettings"] as JsonObject ?? new JsonObject();
        outbound["streamSettings"] = streamSettings;
        var sockopt = streamSettings["sockopt"] as JsonObject ?? new JsonObject();
        streamSettings["sockopt"] = sockopt;
        sockopt["interface"] = interfaceName;

        if (streamSettings["xhttpSettings"]?["extra"]?["downloadSettings"] is JsonObject downloadSettings)
        {
            var downloadSockopt = downloadSettings["sockopt"] as JsonObject ?? new JsonObject();
            downloadSettings["sockopt"] = downloadSockopt;
            downloadSockopt["interface"] = interfaceName;
        }

        BindEchSocket(streamSettings["tlsSettings"] as JsonObject, interfaceName);
        BindEchSocket(streamSettings["realitySettings"] as JsonObject, interfaceName);
    }

    private static void BindEchSocket(JsonObject? securitySettings, string interfaceName)
    {
        if (securitySettings?["echSockopt"] is not JsonObject echSockopt)
        {
            return;
        }

        echSockopt["interface"] = interfaceName;
    }

    private static JsonObject BuildRelayOutbound(Socks5RelayEndpoint endpoint) =>
        new()
        {
            ["tag"] = "direct",
            ["protocol"] = "socks",
            ["settings"] = new JsonObject
            {
                ["servers"] = new JsonArray(
                    new JsonObject
                    {
                        ["address"] = endpoint.Address,
                        ["port"] = endpoint.Port,
                        ["users"] = new JsonArray(
                            new JsonObject
                            {
                                ["user"] = endpoint.Username,
                                ["pass"] = endpoint.Password,
                            }),
                    }),
            },
        };

    private static bool HasOneNonLoopbackServer(JsonObject outbound)
    {
        if (outbound["settings"] is not JsonObject settings)
        {
            return false;
        }

        string? address = null;
        if (settings["vnext"] is JsonArray { Count: 1 } vnext
            && vnext[0] is JsonObject vnextServer)
        {
            address = TransformationUtilities.GetString(vnextServer["address"]);
        }
        else if (settings["servers"] is JsonArray { Count: 1 } servers
                 && servers[0] is JsonObject server)
        {
            address = TransformationUtilities.GetString(server["address"]);
        }
        else
        {
            address = TransformationUtilities.GetString(settings["address"]);
        }

        return !string.IsNullOrWhiteSpace(address)
            && !TransformationUtilities.IsLoopbackHost(address);
    }

    private static bool ValidatePatchedConfiguration(
        JsonArray outbounds,
        JsonObject tunInbound,
        JsonObject dns,
        IReadOnlyList<(JsonObject Outbound, int Index, string Tag)> proxies,
        V2rayNConfigPatchRequest request,
        ImmutableArray<ConfigurationDiagnostic>.Builder diagnostics)
    {
        var direct = outbounds
            .OfType<JsonObject>()
            .SingleOrDefault(outbound =>
                "direct".Equals(
                    TransformationUtilities.GetString(outbound["tag"]),
                    StringComparison.Ordinal));
        var relayServer = direct?["settings"]?["servers"]?[0] as JsonObject;
        var relayIsValid = direct is not null
            && "socks".Equals(
                TransformationUtilities.GetString(direct["protocol"]),
                StringComparison.Ordinal)
            && request.DirectRelay.Address.Equals(
                TransformationUtilities.GetString(relayServer?["address"]),
                StringComparison.Ordinal)
            && relayServer?["port"]?.GetValue<int>() == request.DirectRelay.Port
            && direct["streamSettings"] is null
            && direct["sendThrough"] is null;
        if (!relayIsValid)
        {
            diagnostics.Add(TransformationUtilities.Error(
                V2rayNDiagnosticCodes.ValidationFailed,
                "The Xray direct outbound did not validate as an unbound loopback SOCKS5 relay.",
                "$.outbounds"));
        }

        foreach (var (proxy, index, _) in proxies)
        {
            if (!request.MobileInterfaceName.Equals(
                    TransformationUtilities.GetString(
                        proxy["streamSettings"]?["sockopt"]?["interface"]),
                    StringComparison.Ordinal))
            {
                diagnostics.Add(TransformationUtilities.Error(
                    V2rayNDiagnosticCodes.ValidationFailed,
                    "A physical Xray proxy outbound is not bound to the selected mobile interface.",
                    $"$.outbounds[{index}].streamSettings.sockopt.interface"));
            }
        }

        var tunIsBound = request.MobileInterfaceName.Equals(
            TransformationUtilities.GetString(
                tunInbound["settings"]?["autoOutboundsInterface"]),
            StringComparison.Ordinal);
        var dnsServer = dns["servers"]?[0] as JsonObject;
        var dnsIsLocal = dns["servers"] is JsonArray { Count: 1 }
            && request.DnsBroker.Address.Equals(
                TransformationUtilities.GetString(dnsServer?["address"]),
                StringComparison.Ordinal)
            && dnsServer?["port"]?.GetValue<int>() == request.DnsBroker.Port;
        if (!tunIsBound || !dnsIsLocal)
        {
            diagnostics.Add(TransformationUtilities.Error(
                V2rayNDiagnosticCodes.ValidationFailed,
                "The Xray TUN default interface or DNS Broker endpoint failed validation.",
                "$"));
        }

        return diagnostics.All(item => item.Severity != ConfigurationDiagnosticSeverity.Error);
    }

    private static void ValidateRoutingReferences(
        JsonObject routing,
        HashSet<string> outboundTags,
        ImmutableArray<ConfigurationDiagnostic>.Builder diagnostics)
    {
        if (routing["rules"] is not JsonArray rules)
        {
            return;
        }

        for (var index = 0; index < rules.Count; index++)
        {
            if (rules[index] is not JsonObject rule)
            {
                diagnostics.Add(Unsupported(
                    "Every Xray routing rule must be an object.",
                    $"$.routing.rules[{index}]"));
                continue;
            }

            var outboundTag = TransformationUtilities.GetString(rule["outboundTag"]);
            if (rule["outboundTag"] is not null
                && (string.IsNullOrWhiteSpace(outboundTag)
                    || !outboundTags.Contains(outboundTag)))
            {
                diagnostics.Add(Unsupported(
                    "An Xray routing rule refers to an unknown outbound tag.",
                    $"$.routing.rules[{index}].outboundTag"));
            }

            if (rule["balancerTag"] is not null)
            {
                diagnostics.Add(Unsupported(
                    "Balancer routing rules are outside the standard single-active-node profile.",
                    $"$.routing.rules[{index}].balancerTag"));
            }
        }
    }

    private static bool IsPreSocksTag(string? tag) => tag is not null
        && (tag.Contains("pre-socks", StringComparison.OrdinalIgnoreCase)
            || tag.Contains("pre_socks", StringComparison.OrdinalIgnoreCase));

    private static ConfigurationDiagnostic Unsupported(string message, string path) =>
        TransformationUtilities.Error(
            V2rayNDiagnosticCodes.UnsupportedTopology,
            message,
            path);
}
