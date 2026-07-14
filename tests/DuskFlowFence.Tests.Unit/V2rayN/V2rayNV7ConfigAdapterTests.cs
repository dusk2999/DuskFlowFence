using System.Text.Json.Nodes;
using DuskFlowFence.V2rayN.Abstractions;
using DuskFlowFence.V2rayN.V7;

namespace DuskFlowFence.Tests.Unit.V2rayN;

[TestClass]
public sealed class V2rayNV7ConfigAdapterTests
{
    private readonly V2rayNV7ConfigAdapter _adapter = new();

    [TestMethod]
    public void VersionPolicyUsesExactAllowlist()
    {
        Assert.HasCount(1, _adapter.SupportedVersions);
        Assert.AreEqual("7.23.4", _adapter.SupportedVersions[0].FileVersion.ToString());

        Assert.IsTrue(CreateRequest(XrayConfig(), "7.23.4.0").FileVersion.EndsWith(".0", StringComparison.Ordinal));
        Assert.IsTrue(_adapter.Transform(CreateRequest(XrayConfig(), "7.23.4.0")).Succeeded);

        var rejected = _adapter.Transform(CreateRequest(XrayConfig(), "7.23.5"));
        Assert.IsFalse(rejected.Succeeded);
        HasDiagnostic(rejected, V2rayNDiagnosticCodes.UnsupportedVersion);
    }

    [TestMethod]
    public void DetectorRecognizesXrayAndSingBoxAndRejectsMixedSchema()
    {
        var detector = new V2rayNConfigurationDetector();

        Assert.AreEqual(V2rayNCoreType.Xray, detector.Detect(XrayConfig()).CoreType);
        Assert.AreEqual(V2rayNCoreType.SingBox, detector.Detect(SingBoxConfig()).CoreType);

        const string mixed = """
            {
              "outbounds": [{ "tag": "proxy", "protocol": "vless", "type": "vless" }],
              "routing": {},
              "route": {}
            }
            """;
        var result = detector.Detect(mixed);
        Assert.IsFalse(result.Succeeded);
        Assert.IsTrue(result.Diagnostics.Any(
            diagnostic => diagnostic.Code == V2rayNDiagnosticCodes.AmbiguousConfiguration));
    }

    [TestMethod]
    public void DuplicateJsonPropertiesAreRejectedBeforeInterpretation()
    {
        const string duplicate = """
            {
              "outbounds": [],
              "outbounds": [],
              "routing": {}
            }
            """;

        var result = new V2rayNConfigurationDetector().Detect(duplicate);

        Assert.IsFalse(result.Succeeded);
        Assert.IsTrue(result.Diagnostics.Any(
            diagnostic => diagnostic.Code == V2rayNDiagnosticCodes.DuplicateJsonProperty));
    }

    [TestMethod]
    public void XrayPatchPreservesRoutingAndMovesDirectProxyAndDnsToRequiredEndpoints()
    {
        var source = XrayConfig();
        var sourceRules = Parse(source)["routing"]!["rules"]!.ToJsonString();

        var result = _adapter.Transform(CreateRequest(source));

        Assert.IsTrue(result.Succeeded, Diagnostics(result));
        Assert.AreEqual(V2rayNCoreType.Xray, result.DetectedCoreType);
        Assert.AreNotEqual(result.OriginalSha256, result.PatchedSha256);
        Assert.AreEqual("v2rayn-7.23.4-generated-config-v1", result.SchemaId);
        var patched = Parse(result.PatchedJson!);
        Assert.AreEqual(sourceRules, patched["routing"]!["rules"]!.ToJsonString());

        var direct = FindOutbound(patched, "direct");
        Assert.AreEqual("socks", direct["protocol"]!.GetValue<string>());
        Assert.AreEqual("127.0.0.1", direct["settings"]!["servers"]![0]!["address"]!.GetValue<string>());
        Assert.AreEqual(28080, direct["settings"]!["servers"]![0]!["port"]!.GetValue<int>());
        Assert.IsNull(direct["streamSettings"]);

        var proxy = FindOutbound(patched, "proxy");
        Assert.AreEqual("USB Tether", proxy["streamSettings"]!["sockopt"]!["interface"]!.GetValue<string>());
        Assert.AreEqual(
            "USB Tether",
            proxy["streamSettings"]!["xhttpSettings"]!["extra"]!["downloadSettings"]!["sockopt"]!["interface"]!.GetValue<string>());
        Assert.AreEqual(
            "USB Tether",
            patched["inbounds"]![1]!["settings"]!["autoOutboundsInterface"]!.GetValue<string>());
        Assert.AreEqual("127.0.0.1", patched["dns"]!["servers"]![0]!["address"]!.GetValue<string>());
        Assert.AreEqual(25353, patched["dns"]!["servers"]![0]!["port"]!.GetValue<int>());

        Assert.AreEqual("8.8.8.8", Parse(source)["dns"]!["servers"]![0]!.GetValue<string>());
    }

    [TestMethod]
    public void XrayUnknownExpectedCoreAndComplexDialerFailClosed()
    {
        var mismatch = _adapter.Transform(CreateRequest(
            XrayConfig(),
            expectedCoreType: V2rayNCoreType.SingBox));
        Assert.IsFalse(mismatch.Succeeded);
        HasDiagnostic(mismatch, V2rayNDiagnosticCodes.CoreTypeMismatch);

        var root = Parse(XrayConfig());
        FindOutbound(root, "proxy")["streamSettings"]!["sockopt"]!["dialerProxy"] = "pre-socks";
        var complex = _adapter.Transform(CreateRequest(root.ToJsonString()));
        Assert.IsFalse(complex.Succeeded);
        HasDiagnostic(complex, V2rayNDiagnosticCodes.UnsupportedTopology);
    }

    [TestMethod]
    public void XrayMultipleFreedomOutboundsFailClosedWithoutPatchedConfig()
    {
        var root = Parse(XrayConfig());
        root["outbounds"]!.AsArray().Add(
            new JsonObject
            {
                ["tag"] = "another-direct",
                ["protocol"] = "freedom",
                ["settings"] = new JsonObject(),
            });

        var result = _adapter.Transform(CreateRequest(root.ToJsonString()));

        Assert.IsFalse(result.Succeeded);
        Assert.IsNull(result.PatchedJson);
        HasDiagnostic(result, V2rayNDiagnosticCodes.UnsupportedTopology);
    }

    [TestMethod]
    public void SingBoxPatchPreservesRouteRulesAndCentralizesDns()
    {
        var source = SingBoxConfig();
        var sourceRules = Parse(source)["route"]!["rules"]!.ToJsonString();

        var result = _adapter.Transform(CreateRequest(
            source,
            expectedCoreType: V2rayNCoreType.SingBox));

        Assert.IsTrue(result.Succeeded, Diagnostics(result));
        var patched = Parse(result.PatchedJson!);
        Assert.AreEqual(sourceRules, patched["route"]!["rules"]!.ToJsonString());
        Assert.IsFalse(patched["route"]!["auto_detect_interface"]!.GetValue<bool>());
        Assert.AreEqual("USB Tether", patched["route"]!["default_interface"]!.GetValue<string>());
        Assert.AreEqual(
            "duskflowfence-dns",
            patched["route"]!["default_domain_resolver"]!["server"]!.GetValue<string>());

        var direct = FindOutbound(patched, "direct");
        Assert.AreEqual("socks", direct["type"]!.GetValue<string>());
        Assert.AreEqual("127.0.0.1", direct["server"]!.GetValue<string>());
        Assert.IsNull(direct["bind_interface"]);
        Assert.AreEqual("USB Tether", FindOutbound(patched, "proxy")["bind_interface"]!.GetValue<string>());
        Assert.AreEqual(
            "duskflowfence-dns",
            FindOutbound(patched, "proxy")["domain_resolver"]!["server"]!.GetValue<string>());
        Assert.IsTrue(patched["inbounds"]![1]!["strict_route"]!.GetValue<bool>());

        Assert.HasCount(2, patched["dns"]!["servers"]!.AsArray());
        Assert.HasCount(2, patched["dns"]!["rules"]!.AsArray());
        Assert.AreEqual("duskflowfence-dns", patched["dns"]!["final"]!.GetValue<string>());
        Assert.AreEqual("127.0.0.1", patched["dns"]!["servers"]![0]!["server"]!.GetValue<string>());
        Assert.AreEqual("hosts", patched["dns"]!["servers"]![1]!["tag"]!.GetValue<string>());
        Assert.AreEqual("duskflowfence-dns", patched["dns"]!["rules"]![0]!["server"]!.GetValue<string>());
        Assert.AreEqual("hosts", patched["dns"]!["rules"]![1]!["server"]!.GetValue<string>());
    }

    [TestMethod]
    public void SingBoxDetourBindsOnlyPhysicalTerminal()
    {
        var root = Parse(SingBoxConfig());
        FindOutbound(root, "proxy")["detour"] = "transport";
        root["outbounds"]!.AsArray().Add(
            new JsonObject
            {
                ["type"] = "socks",
                ["tag"] = "transport",
                ["server"] = "gateway.example",
                ["server_port"] = 1080,
            });

        var result = _adapter.Transform(CreateRequest(
            root.ToJsonString(),
            expectedCoreType: V2rayNCoreType.SingBox));

        Assert.IsTrue(result.Succeeded, Diagnostics(result));
        var patched = Parse(result.PatchedJson!);
        Assert.IsNull(FindOutbound(patched, "proxy")["bind_interface"]);
        Assert.AreEqual(
            "USB Tether",
            FindOutbound(patched, "transport")["bind_interface"]!.GetValue<string>());
    }

    [TestMethod]
    public void SingBoxSelectorIsPreservedWhileEveryPhysicalMemberIsBound()
    {
        var root = Parse(SingBoxConfig());
        var physical = FindOutbound(root, "proxy");
        physical["tag"] = "node-1";
        root["outbounds"]!.AsArray().Insert(
            0,
            new JsonObject
            {
                ["type"] = "selector",
                ["tag"] = "proxy",
                ["outbounds"] = new JsonArray("node-1"),
            });

        var result = _adapter.Transform(CreateRequest(
            root.ToJsonString(),
            expectedCoreType: V2rayNCoreType.SingBox));

        Assert.IsTrue(result.Succeeded, Diagnostics(result));
        var patched = Parse(result.PatchedJson!);
        Assert.AreEqual("selector", FindOutbound(patched, "proxy")["type"]!.GetValue<string>());
        Assert.AreEqual("node-1", FindOutbound(patched, "proxy")["outbounds"]![0]!.GetValue<string>());
        Assert.AreEqual("USB Tether", FindOutbound(patched, "node-1")["bind_interface"]!.GetValue<string>());
    }

    [TestMethod]
    public void SingBoxUnknownOutboundEndpointAndBrokenRouteFailClosed()
    {
        var unknown = Parse(SingBoxConfig());
        FindOutbound(unknown, "proxy")["type"] = "future-protocol";
        var unknownResult = _adapter.Transform(CreateRequest(
            unknown.ToJsonString(),
            expectedCoreType: V2rayNCoreType.SingBox));
        Assert.IsFalse(unknownResult.Succeeded);
        HasDiagnostic(unknownResult, V2rayNDiagnosticCodes.UnsupportedTopology);

        var endpoint = Parse(SingBoxConfig());
        endpoint["endpoints"] = new JsonArray(
            new JsonObject { ["type"] = "wireguard", ["tag"] = "wg" });
        var endpointResult = _adapter.Transform(CreateRequest(
            endpoint.ToJsonString(),
            expectedCoreType: V2rayNCoreType.SingBox));
        Assert.IsFalse(endpointResult.Succeeded);
        HasDiagnostic(endpointResult, V2rayNDiagnosticCodes.UnsupportedTopology);

        var route = Parse(SingBoxConfig());
        route["route"]!["rules"]![0]!["outbound"] = "missing";
        var routeResult = _adapter.Transform(CreateRequest(
            route.ToJsonString(),
            expectedCoreType: V2rayNCoreType.SingBox));
        Assert.IsFalse(routeResult.Succeeded);
        HasDiagnostic(routeResult, V2rayNDiagnosticCodes.UnsupportedTopology);
    }

    [TestMethod]
    public void NonLoopbackControlEndpointsAreRejectedBeforeConfigurationPatch()
    {
        var request = CreateRequest(XrayConfig()) with
        {
            DirectRelay = new Socks5RelayEndpoint("192.168.1.2", 28080, "session", "secret"),
        };

        var result = _adapter.Transform(request);

        Assert.IsFalse(result.Succeeded);
        Assert.IsNull(result.PatchedJson);
        HasDiagnostic(result, V2rayNDiagnosticCodes.InvalidRequest);
    }

    [TestMethod]
    public void MalformedNestedDialFieldsAreRejectedWithoutThrowing()
    {
        var xray = Parse(XrayConfig());
        FindOutbound(xray, "proxy")["streamSettings"]!["xhttpSettings"] = "not-an-object";
        var xrayResult = _adapter.Transform(CreateRequest(xray.ToJsonString()));
        Assert.IsFalse(xrayResult.Succeeded);
        HasDiagnostic(xrayResult, V2rayNDiagnosticCodes.UnsupportedTopology);

        var singBox = Parse(SingBoxConfig());
        FindOutbound(singBox, "proxy")["detour"] = new JsonObject { ["tag"] = "transport" };
        var singBoxResult = _adapter.Transform(CreateRequest(
            singBox.ToJsonString(),
            expectedCoreType: V2rayNCoreType.SingBox));
        Assert.IsFalse(singBoxResult.Succeeded);
        HasDiagnostic(singBoxResult, V2rayNDiagnosticCodes.UnsupportedTopology);
    }

    [TestMethod]
    public void ContractStringRepresentationsRedactCoreAndRelaySecrets()
    {
        var request = CreateRequest(XrayConfig());
        var result = _adapter.Transform(request);

        Assert.IsFalse(request.ToString().Contains("private-id", StringComparison.Ordinal));
        Assert.IsFalse(request.ToString().Contains("secret", StringComparison.Ordinal));
        Assert.IsFalse(request.DirectRelay.ToString().Contains("secret", StringComparison.Ordinal));
        Assert.IsFalse(result.ToString().Contains("private-id", StringComparison.Ordinal));
        Assert.IsFalse(result.ToString().Contains("secret", StringComparison.Ordinal));
        Assert.IsTrue(result.ToString().Contains("<redacted>", StringComparison.Ordinal));
    }

    private static V2rayNConfigPatchRequest CreateRequest(
        string source,
        string version = "7.23.4",
        V2rayNCoreType expectedCoreType = V2rayNCoreType.Xray) =>
        new(
            version,
            expectedCoreType,
            source,
            "USB Tether",
            new Socks5RelayEndpoint("127.0.0.1", 28080, "session", "secret"),
            new DnsBrokerEndpoint("127.0.0.1", 25353));

    private static JsonObject Parse(string json) => JsonNode.Parse(json)!.AsObject();

    private static JsonObject FindOutbound(JsonObject root, string tag) => root["outbounds"]!
        .AsArray()
        .OfType<JsonObject>()
        .Single(outbound => tag.Equals(outbound["tag"]!.GetValue<string>(), StringComparison.Ordinal));

    private static void HasDiagnostic(V2rayNConfigPatchResult result, string code) =>
        Assert.IsTrue(
            result.Diagnostics.Any(diagnostic => diagnostic.Code == code),
            Diagnostics(result));

    private static string Diagnostics(V2rayNConfigPatchResult result) => string.Join(
        Environment.NewLine,
        result.Diagnostics.Select(diagnostic => $"{diagnostic.Code}: {diagnostic.Message}"));

    private static string XrayConfig() => """
        {
          "log": { "loglevel": "warning" },
          "inbounds": [
            {
              "tag": "mixed",
              "protocol": "socks",
              "listen": "127.0.0.1",
              "port": 10808,
              "settings": { "udp": true }
            },
            {
              "tag": "tun",
              "protocol": "tun",
              "settings": {
                "name": "xray_tun",
                "gateway": ["172.18.0.1/30", "fdfe:dcba:9876::1/126"],
                "autoSystemRoutingTable": ["0.0.0.0/0", "::/0"],
                "autoOutboundsInterface": "auto",
                "dns": ["172.18.0.1"]
              }
            }
          ],
          "outbounds": [
            {
              "tag": "proxy",
              "protocol": "vless",
              "settings": {
                "vnext": [
                  {
                    "address": "node.example",
                    "port": 443,
                    "users": [{ "id": "private-id", "encryption": "none" }]
                  }
                ]
              },
              "streamSettings": {
                "network": "xhttp",
                "sockopt": { "tcpFastOpen": true },
                "xhttpSettings": {
                  "extra": {
                    "downloadSettings": {
                      "sockopt": { "tcpFastOpen": false }
                    }
                  }
                }
              }
            },
            {
              "tag": "direct",
              "protocol": "freedom",
              "settings": { "domainStrategy": "UseIP" }
            },
            { "tag": "block", "protocol": "blackhole", "settings": {} },
            { "tag": "dns-out", "protocol": "dns", "settings": {} }
          ],
          "dns": {
            "servers": ["8.8.8.8"],
            "queryStrategy": "UseIP"
          },
          "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
              { "type": "field", "domain": ["geosite:cn"], "outboundTag": "direct" },
              { "type": "field", "network": "tcp,udp", "outboundTag": "proxy" }
            ]
          }
        }
        """;

    private static string SingBoxConfig() => """
        {
          "log": { "level": "warn" },
          "inbounds": [
            {
              "type": "mixed",
              "tag": "mixed",
              "listen": "127.0.0.1",
              "listen_port": 10808
            },
            {
              "type": "tun",
              "tag": "tun",
              "interface_name": "singbox_tun",
              "address": ["172.18.0.1/30", "fdfe:dcba:9876::1/126"],
              "auto_route": true,
              "strict_route": true,
              "stack": "system"
            }
          ],
          "outbounds": [
            {
              "type": "vless",
              "tag": "proxy",
              "server": "node.example",
              "server_port": 443,
              "uuid": "private-id",
              "domain_resolver": { "server": "local", "strategy": "prefer_ipv4" },
              "tls": { "enabled": true, "server_name": "node.example" }
            },
            { "type": "direct", "tag": "direct" },
            { "type": "block", "tag": "block" },
            { "type": "dns", "tag": "dns-out" }
          ],
          "dns": {
            "servers": [
              { "type": "udp", "tag": "local", "server": "223.5.5.5" },
              { "type": "https", "tag": "remote", "server": "1.1.1.1", "detour": "proxy" },
              {
                "type": "hosts",
                "tag": "hosts",
                "predefined": { "router.local": ["172.16.206.150"] }
              }
            ],
            "rules": [
              { "domain_suffix": ["cn"], "server": "local" },
              { "domain": ["router.local"], "server": "hosts" }
            ],
            "final": "remote",
            "strategy": "prefer_ipv4"
          },
          "route": {
            "auto_detect_interface": true,
            "default_domain_resolver": { "server": "local", "strategy": "prefer_ipv4" },
            "rules": [
              { "domain_suffix": ["cn"], "outbound": "direct" },
              { "action": "hijack-dns", "protocol": ["dns"] }
            ],
            "final": "proxy"
          }
        }
        """;
}
