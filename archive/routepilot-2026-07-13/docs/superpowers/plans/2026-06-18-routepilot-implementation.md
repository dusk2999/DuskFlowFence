# RoutePilot Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the first working RoutePilot Windows desktop app: a WPF tray application that manages hotspot-bound proxy-node routes, supervises reconnects, logs changes, and supports rollback.

**Architecture:** Split the project into a testable `RoutePilot.Core` library and a Windows-only `RoutePilot.App` WPF shell. Core owns models, config, DNS abstractions, route reconciliation, validation, and logging contracts; App owns WPF UI, tray behavior, PowerShell-backed Windows network operations, and the background supervisor loop.

**Tech Stack:** .NET 8, C#, WPF, MSTest, Windows PowerShell cmdlets (`Get-NetIPConfiguration`, `Get-NetIPInterface`, `New-NetRoute`, `Remove-NetRoute`, `Set-NetIPInterface`, `Find-NetRoute`, `Test-NetConnection`).

---

## File Structure

- Create: `RoutePilot.sln`  
  Solution containing the app, core library, and tests.
- Create: `src/RoutePilot.Core/RoutePilot.Core.csproj`  
  Cross-platform-ish .NET 8 class library for testable logic.
- Create: `src/RoutePilot.Core/Models/*.cs`  
  Interface snapshots, node config, route config, health, command records, config file model.
- Create: `src/RoutePilot.Core/Services/*.cs`  
  Pure services for IP classification, DNS resolution, route reconciliation, config load/save, event logging.
- Create: `src/RoutePilot.App/RoutePilot.App.csproj`  
  Windows WPF executable targeting `net8.0-windows`.
- Create/Modify: `src/RoutePilot.App/App.xaml`, `App.xaml.cs`, `MainWindow.xaml`, `MainWindow.xaml.cs`  
  Main application shell and window.
- Create: `src/RoutePilot.Core/ViewModels/*.cs`  
  Testable view models for dashboard, nodes, diagnostics, and policy.
- Create: `src/RoutePilot.App/Services/*.cs`  
  Windows network adapter, PowerShell command runner, elevation helper, supervisor host, and tray service.
- Create: `tests/RoutePilot.Core.Tests/RoutePilot.Core.Tests.csproj`  
  MSTest project.
- Create: `tests/RoutePilot.Core.Tests/*Tests.cs`  
  Unit tests for core logic.
- Create: `README.md`  
  Build/run notes and safety boundaries.

---

### Task 1: Scaffold Solution And Baseline Test

**Files:**
- Create: `RoutePilot.sln`
- Create: `src/RoutePilot.Core/RoutePilot.Core.csproj`
- Create: `src/RoutePilot.App/RoutePilot.App.csproj`
- Create: `tests/RoutePilot.Core.Tests/RoutePilot.Core.Tests.csproj`
- Create: `tests/RoutePilot.Core.Tests/SmokeTests.cs`
- Modify: `.gitignore`

- [ ] **Step 1: Scaffold projects**

Run:

```powershell
dotnet new sln -n RoutePilot
dotnet new classlib -n RoutePilot.Core -o src\RoutePilot.Core -f net8.0
dotnet new wpf -n RoutePilot.App -o src\RoutePilot.App -f net8.0-windows
dotnet new mstest -n RoutePilot.Core.Tests -o tests\RoutePilot.Core.Tests -f net8.0
dotnet sln RoutePilot.sln add src\RoutePilot.Core\RoutePilot.Core.csproj
dotnet sln RoutePilot.sln add src\RoutePilot.App\RoutePilot.App.csproj
dotnet sln RoutePilot.sln add tests\RoutePilot.Core.Tests\RoutePilot.Core.Tests.csproj
dotnet add src\RoutePilot.App\RoutePilot.App.csproj reference src\RoutePilot.Core\RoutePilot.Core.csproj
dotnet add tests\RoutePilot.Core.Tests\RoutePilot.Core.Tests.csproj reference src\RoutePilot.Core\RoutePilot.Core.csproj
```

Expected: solution and three projects are created successfully.

- [ ] **Step 2: Add ignore rules**

Create or update `.gitignore` with:

```gitignore
bin/
obj/
.vs/
.worktrees/
worktrees/
TestResults/
*.user
*.suo
```

- [ ] **Step 3: Write the failing smoke test**

Replace `tests/RoutePilot.Core.Tests/UnitTest1.cs` with `tests/RoutePilot.Core.Tests/SmokeTests.cs`:

```csharp
namespace RoutePilot.Core.Tests;

[TestClass]
public sealed class SmokeTests
{
    [TestMethod]
    public void ProductName_IsRoutePilot()
    {
        Assert.AreEqual("RoutePilot", ProductInfo.Name);
    }
}
```

- [ ] **Step 4: Run test to verify it fails**

Run:

```powershell
dotnet test RoutePilot.sln --no-restore
```

Expected: FAIL because `ProductInfo` does not exist.

- [ ] **Step 5: Add minimal implementation**

Create `src/RoutePilot.Core/ProductInfo.cs`:

```csharp
namespace RoutePilot.Core;

public static class ProductInfo
{
    public const string Name = "RoutePilot";
}
```

- [ ] **Step 6: Run test to verify it passes**

Run:

```powershell
dotnet test RoutePilot.sln
```

Expected: PASS.

- [ ] **Step 7: Commit**

Run:

```powershell
git add .gitignore RoutePilot.sln src tests
git commit -m "chore: scaffold RoutePilot solution"
```

---

### Task 2: Core Models And IP Validation

**Files:**
- Create: `src/RoutePilot.Core/Models/InterfaceSnapshot.cs`
- Create: `src/RoutePilot.Core/Models/NodeConfig.cs`
- Create: `src/RoutePilot.Core/Models/RouteStoreMode.cs`
- Create: `src/RoutePilot.Core/Models/ManagedRouteRecord.cs`
- Create: `src/RoutePilot.Core/Models/RoutePilotConfig.cs`
- Create: `src/RoutePilot.Core/Services/IpAddressClassifier.cs`
- Create: `tests/RoutePilot.Core.Tests/IpAddressClassifierTests.cs`

- [ ] **Step 1: Write failing IP classification tests**

Create `tests/RoutePilot.Core.Tests/IpAddressClassifierTests.cs`:

```csharp
using RoutePilot.Core.Services;

namespace RoutePilot.Core.Tests;

[TestClass]
public sealed class IpAddressClassifierTests
{
    [DataTestMethod]
    [DataRow("127.0.0.1")]
    [DataRow("10.0.0.5")]
    [DataRow("172.16.0.1")]
    [DataRow("192.168.43.1")]
    [DataRow("169.254.10.20")]
    [DataRow("224.0.0.1")]
    public void IsUnsafeRouteTarget_ReturnsTrue_ForLocalOrPrivateAddresses(string ip)
    {
        Assert.IsTrue(IpAddressClassifier.IsUnsafeRouteTarget(ip));
    }

    [DataTestMethod]
    [DataRow("1.1.1.1")]
    [DataRow("8.8.8.8")]
    [DataRow("93.184.216.34")]
    public void IsUnsafeRouteTarget_ReturnsFalse_ForPublicIpv4Addresses(string ip)
    {
        Assert.IsFalse(IpAddressClassifier.IsUnsafeRouteTarget(ip));
    }

    [TestMethod]
    public void IsUnsafeRouteTarget_ReturnsTrue_ForIpv6BecauseFirstVersionIsIpv4Only()
    {
        Assert.IsTrue(IpAddressClassifier.IsUnsafeRouteTarget("2606:4700:4700::1111"));
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run:

```powershell
dotnet test tests\RoutePilot.Core.Tests\RoutePilot.Core.Tests.csproj --filter IpAddressClassifierTests
```

Expected: FAIL because `IpAddressClassifier` does not exist.

- [ ] **Step 3: Add models and classifier**

Create `src/RoutePilot.Core/Models/InterfaceSnapshot.cs`:

```csharp
namespace RoutePilot.Core.Models;

public sealed record InterfaceSnapshot(
    string Alias,
    int InterfaceIndex,
    string? Ipv4Address,
    string? Ipv4Gateway,
    int? InterfaceMetric,
    bool IsUp);
```

Create `src/RoutePilot.Core/Models/NodeConfig.cs`:

```csharp
namespace RoutePilot.Core.Models;

public sealed record NodeConfig(
    Guid Id,
    string Name,
    string Host,
    int? Port,
    string? Note,
    bool Enabled)
{
    public static NodeConfig Create(string name, string host, int? port = null, string? note = null)
        => new(Guid.NewGuid(), name, host, port, note, true);
}
```

Create `src/RoutePilot.Core/Models/RouteStoreMode.cs`:

```csharp
namespace RoutePilot.Core.Models;

public enum RouteStoreMode
{
    ActiveStore,
    PersistentStore
}
```

Create `src/RoutePilot.Core/Models/ManagedRouteRecord.cs`:

```csharp
namespace RoutePilot.Core.Models;

public sealed record ManagedRouteRecord(
    Guid NodeId,
    string DestinationPrefix,
    int InterfaceIndex,
    string NextHop,
    RouteStoreMode StoreMode,
    DateTimeOffset CreatedAt);
```

Create `src/RoutePilot.Core/Models/RoutePilotConfig.cs`:

```csharp
namespace RoutePilot.Core.Models;

public sealed class RoutePilotConfig
{
    public string? CampusInterfaceAlias { get; set; }
    public int? CampusInterfaceIndex { get; set; }
    public string? HotspotInterfaceAlias { get; set; }
    public int? HotspotInterfaceIndex { get; set; }
    public int CampusMetric { get; set; } = 10;
    public int HotspotMetric { get; set; } = 80;
    public RouteStoreMode StoreMode { get; set; } = RouteStoreMode.ActiveStore;
    public int DnsRefreshSeconds { get; set; } = 300;
    public int SupervisorIntervalSeconds { get; set; } = 10;
    public bool RestoreOnGatewayChange { get; set; } = true;
    public bool RestoreOnRouteLoss { get; set; } = true;
    public List<NodeConfig> Nodes { get; set; } = [];
    public List<ManagedRouteRecord> ManagedRoutes { get; set; } = [];
}
```

Create `src/RoutePilot.Core/Services/IpAddressClassifier.cs`:

```csharp
using System.Net;
using System.Net.Sockets;

namespace RoutePilot.Core.Services;

public static class IpAddressClassifier
{
    public static bool IsUnsafeRouteTarget(string addressText)
    {
        if (!IPAddress.TryParse(addressText, out var address))
        {
            return true;
        }

        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return true;
        }

        var bytes = address.GetAddressBytes();
        return bytes[0] == 10
            || bytes[0] == 127
            || bytes[0] == 169 && bytes[1] == 254
            || bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31
            || bytes[0] == 192 && bytes[1] == 168
            || bytes[0] >= 224;
    }
}
```

- [ ] **Step 4: Run tests**

Run:

```powershell
dotnet test RoutePilot.sln
```

Expected: PASS.

- [ ] **Step 5: Commit**

Run:

```powershell
git add src\RoutePilot.Core tests\RoutePilot.Core.Tests
git commit -m "feat: add core route models"
```

---

### Task 3: Route Reconciliation Engine

**Files:**
- Create: `src/RoutePilot.Core/Models/RouteOperation.cs`
- Create: `src/RoutePilot.Core/Models/RouteReconciliationInput.cs`
- Create: `src/RoutePilot.Core/Services/RouteReconciler.cs`
- Create: `tests/RoutePilot.Core.Tests/RouteReconcilerTests.cs`

- [ ] **Step 1: Write failing reconciliation tests**

Create `tests/RoutePilot.Core.Tests/RouteReconcilerTests.cs`:

```csharp
using RoutePilot.Core.Models;
using RoutePilot.Core.Services;

namespace RoutePilot.Core.Tests;

[TestClass]
public sealed class RouteReconcilerTests
{
    [TestMethod]
    public void Plan_ReturnsAddRoute_WhenNodeIpHasNoManagedRoute()
    {
        var node = NodeConfig.Create("node", "203.0.113.10", 443);
        var config = new RoutePilotConfig
        {
            HotspotInterfaceIndex = 22,
            StoreMode = RouteStoreMode.ActiveStore,
            Nodes = [node]
        };
        var input = new RouteReconciliationInput(
            config,
            HotspotGateway: "192.168.43.1",
            ResolvedNodeIps: new Dictionary<Guid, IReadOnlyList<string>> { [node.Id] = ["203.0.113.10"] },
            ExistingManagedRoutes: []);

        var operations = RouteReconciler.Plan(input);

        var add = AssertHasSingle<RouteOperation.AddRoute>(operations);
        Assert.AreEqual("203.0.113.10/32", add.DestinationPrefix);
        Assert.AreEqual(22, add.InterfaceIndex);
        Assert.AreEqual("192.168.43.1", add.NextHop);
    }

    [TestMethod]
    public void Plan_ReturnsRemoveRoute_WhenResolvedIpDisappears()
    {
        var node = NodeConfig.Create("node", "node.example", 443);
        var config = new RoutePilotConfig
        {
            HotspotInterfaceIndex = 22,
            Nodes = [node]
        };
        var stale = new ManagedRouteRecord(node.Id, "203.0.113.10/32", 22, "192.168.43.1", RouteStoreMode.ActiveStore, DateTimeOffset.UnixEpoch);
        var input = new RouteReconciliationInput(
            config,
            HotspotGateway: "192.168.43.1",
            ResolvedNodeIps: new Dictionary<Guid, IReadOnlyList<string>> { [node.Id] = ["198.51.100.20"] },
            ExistingManagedRoutes: [stale]);

        var operations = RouteReconciler.Plan(input);

        Assert.IsTrue(operations.OfType<RouteOperation.RemoveRoute>().Any(op => op.DestinationPrefix == "203.0.113.10/32"));
        Assert.IsTrue(operations.OfType<RouteOperation.AddRoute>().Any(op => op.DestinationPrefix == "198.51.100.20/32"));
    }

    [TestMethod]
    public void Plan_SkipsUnsafePrivateNodeIp()
    {
        var node = NodeConfig.Create("bad", "192.168.1.2", 443);
        var config = new RoutePilotConfig
        {
            HotspotInterfaceIndex = 22,
            Nodes = [node]
        };
        var input = new RouteReconciliationInput(
            config,
            HotspotGateway: "192.168.43.1",
            ResolvedNodeIps: new Dictionary<Guid, IReadOnlyList<string>> { [node.Id] = ["192.168.1.2"] },
            ExistingManagedRoutes: []);

        var operations = RouteReconciler.Plan(input);

        Assert.IsFalse(operations.OfType<RouteOperation.AddRoute>().Any());
        Assert.IsTrue(operations.OfType<RouteOperation.ReportWarning>().Any(w => w.Message.Contains("unsafe", StringComparison.OrdinalIgnoreCase)));
    }

    private static T AssertHasSingle<T>(IReadOnlyList<RouteOperation> operations)
        where T : RouteOperation
    {
        var matches = operations.OfType<T>().ToList();
        Assert.AreEqual(1, matches.Count);
        return matches[0];
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run:

```powershell
dotnet test tests\RoutePilot.Core.Tests\RoutePilot.Core.Tests.csproj --filter RouteReconcilerTests
```

Expected: FAIL because reconciliation types do not exist.

- [ ] **Step 3: Implement reconciliation types**

Create `src/RoutePilot.Core/Models/RouteOperation.cs`:

```csharp
namespace RoutePilot.Core.Models;

public abstract record RouteOperation
{
    public sealed record AddRoute(Guid NodeId, string DestinationPrefix, int InterfaceIndex, string NextHop, RouteStoreMode StoreMode) : RouteOperation;
    public sealed record RemoveRoute(Guid NodeId, string DestinationPrefix, int InterfaceIndex, string NextHop, RouteStoreMode StoreMode) : RouteOperation;
    public sealed record ReportWarning(Guid? NodeId, string Message) : RouteOperation;
}
```

Create `src/RoutePilot.Core/Models/RouteReconciliationInput.cs`:

```csharp
namespace RoutePilot.Core.Models;

public sealed record RouteReconciliationInput(
    RoutePilotConfig Config,
    string HotspotGateway,
    IReadOnlyDictionary<Guid, IReadOnlyList<string>> ResolvedNodeIps,
    IReadOnlyList<ManagedRouteRecord> ExistingManagedRoutes);
```

Create `src/RoutePilot.Core/Services/RouteReconciler.cs`:

```csharp
using RoutePilot.Core.Models;

namespace RoutePilot.Core.Services;

public static class RouteReconciler
{
    public static IReadOnlyList<RouteOperation> Plan(RouteReconciliationInput input)
    {
        var operations = new List<RouteOperation>();
        if (input.Config.HotspotInterfaceIndex is not { } hotspotIndex)
        {
            operations.Add(new RouteOperation.ReportWarning(null, "Hotspot interface is not selected."));
            return operations;
        }

        var desired = new HashSet<(Guid NodeId, string Prefix)>();

        foreach (var node in input.Config.Nodes.Where(node => node.Enabled))
        {
            if (!input.ResolvedNodeIps.TryGetValue(node.Id, out var ips))
            {
                continue;
            }

            foreach (var ip in ips.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (IpAddressClassifier.IsUnsafeRouteTarget(ip))
                {
                    operations.Add(new RouteOperation.ReportWarning(node.Id, $"Skipping unsafe route target {ip}."));
                    continue;
                }

                var prefix = $"{ip}/32";
                desired.Add((node.Id, prefix));
                var existing = input.ExistingManagedRoutes.Any(route =>
                    route.NodeId == node.Id
                    && route.DestinationPrefix.Equals(prefix, StringComparison.OrdinalIgnoreCase)
                    && route.InterfaceIndex == hotspotIndex
                    && route.NextHop.Equals(input.HotspotGateway, StringComparison.OrdinalIgnoreCase)
                    && route.StoreMode == input.Config.StoreMode);

                if (!existing)
                {
                    operations.Add(new RouteOperation.AddRoute(node.Id, prefix, hotspotIndex, input.HotspotGateway, input.Config.StoreMode));
                }
            }
        }

        foreach (var route in input.ExistingManagedRoutes)
        {
            if (!desired.Contains((route.NodeId, route.DestinationPrefix)))
            {
                operations.Add(new RouteOperation.RemoveRoute(route.NodeId, route.DestinationPrefix, route.InterfaceIndex, route.NextHop, route.StoreMode));
            }
        }

        return operations;
    }
}
```

- [ ] **Step 4: Run tests**

Run:

```powershell
dotnet test RoutePilot.sln
```

Expected: PASS.

- [ ] **Step 5: Commit**

Run:

```powershell
git add src\RoutePilot.Core tests\RoutePilot.Core.Tests
git commit -m "feat: add route reconciliation"
```

---

### Task 4: Config Store And Event Log

**Files:**
- Create: `src/RoutePilot.Core/Services/ConfigStore.cs`
- Create: `src/RoutePilot.Core/Services/EventLogStore.cs`
- Create: `tests/RoutePilot.Core.Tests/ConfigStoreTests.cs`
- Create: `tests/RoutePilot.Core.Tests/EventLogStoreTests.cs`

- [ ] **Step 1: Write failing config and log tests**

Create `tests/RoutePilot.Core.Tests/ConfigStoreTests.cs`:

```csharp
using RoutePilot.Core.Models;
using RoutePilot.Core.Services;

namespace RoutePilot.Core.Tests;

[TestClass]
public sealed class ConfigStoreTests
{
    [TestMethod]
    public async Task SaveAndLoadAsync_RoundTripsConfig()
    {
        var path = Path.Combine(Path.GetTempPath(), $"routepilot-{Guid.NewGuid():N}", "config.json");
        var config = new RoutePilotConfig
        {
            CampusInterfaceAlias = "Ethernet",
            HotspotInterfaceAlias = "Wi-Fi",
            Nodes = [NodeConfig.Create("node", "1.1.1.1", 443)]
        };

        await ConfigStore.SaveAsync(path, config, CancellationToken.None);
        var loaded = await ConfigStore.LoadAsync(path, CancellationToken.None);

        Assert.AreEqual("Ethernet", loaded.CampusInterfaceAlias);
        Assert.AreEqual("Wi-Fi", loaded.HotspotInterfaceAlias);
        Assert.AreEqual(1, loaded.Nodes.Count);
        Assert.AreEqual("1.1.1.1", loaded.Nodes[0].Host);
    }

    [TestMethod]
    public async Task LoadAsync_ReturnsDefaultConfig_WhenFileDoesNotExist()
    {
        var path = Path.Combine(Path.GetTempPath(), $"routepilot-{Guid.NewGuid():N}", "missing.json");

        var loaded = await ConfigStore.LoadAsync(path, CancellationToken.None);

        Assert.AreEqual(10, loaded.CampusMetric);
        Assert.AreEqual(80, loaded.HotspotMetric);
    }
}
```

Create `tests/RoutePilot.Core.Tests/EventLogStoreTests.cs`:

```csharp
using RoutePilot.Core.Services;

namespace RoutePilot.Core.Tests;

[TestClass]
public sealed class EventLogStoreTests
{
    [TestMethod]
    public async Task AppendAsync_WritesTimestampedLine()
    {
        var path = Path.Combine(Path.GetTempPath(), $"routepilot-{Guid.NewGuid():N}", "events.log");

        await EventLogStore.AppendAsync(path, "route added", CancellationToken.None);

        var text = await File.ReadAllTextAsync(path);
        StringAssert.Contains(text, "route added");
        StringAssert.Contains(text, "Z");
    }
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run:

```powershell
dotnet test tests\RoutePilot.Core.Tests\RoutePilot.Core.Tests.csproj --filter "ConfigStoreTests|EventLogStoreTests"
```

Expected: FAIL because stores do not exist.

- [ ] **Step 3: Implement stores**

Create `src/RoutePilot.Core/Services/ConfigStore.cs`:

```csharp
using System.Text.Json;
using RoutePilot.Core.Models;

namespace RoutePilot.Core.Services;

public static class ConfigStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public static async Task<RoutePilotConfig> LoadAsync(string path, CancellationToken cancellationToken)
    {
        if (!File.Exists(path))
        {
            return new RoutePilotConfig();
        }

        await using var stream = File.OpenRead(path);
        return await JsonSerializer.DeserializeAsync<RoutePilotConfig>(stream, JsonOptions, cancellationToken)
            ?? new RoutePilotConfig();
    }

    public static async Task SaveAsync(string path, RoutePilotConfig config, CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path) ?? ".");
        await using var stream = File.Create(path);
        await JsonSerializer.SerializeAsync(stream, config, JsonOptions, cancellationToken);
    }
}
```

Create `src/RoutePilot.Core/Services/EventLogStore.cs`:

```csharp
namespace RoutePilot.Core.Services;

public static class EventLogStore
{
    public static async Task AppendAsync(string path, string message, CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path) ?? ".");
        var line = $"{DateTimeOffset.UtcNow:O} {message}{Environment.NewLine}";
        await File.AppendAllTextAsync(path, line, cancellationToken);
    }
}
```

- [ ] **Step 4: Run tests**

Run:

```powershell
dotnet test RoutePilot.sln
```

Expected: PASS.

- [ ] **Step 5: Commit**

Run:

```powershell
git add src\RoutePilot.Core tests\RoutePilot.Core.Tests
git commit -m "feat: add config and event stores"
```

---

### Task 5: Windows Network Service And Elevated Route Helper

**Files:**
- Create: `src/RoutePilot.App/Services/PowerShellRunner.cs`
- Create: `src/RoutePilot.App/Services/WindowsNetworkService.cs`
- Create: `src/RoutePilot.App/Services/ElevationService.cs`
- Create: `src/RoutePilot.Core/Services/RouteCommandFormatter.cs`
- Create: `tests/RoutePilot.Core.Tests/RouteCommandFormatterTests.cs`

- [ ] **Step 1: Write failing command formatting tests**

Create `tests/RoutePilot.Core.Tests/RouteCommandFormatterTests.cs`:

```csharp
using RoutePilot.Core.Services;
using RoutePilot.Core.Models;

namespace RoutePilot.Core.Tests;

[TestClass]
public sealed class RouteCommandFormatterTests
{
    [TestMethod]
    public void NewRouteCommand_UsesDestinationInterfaceNextHopAndPolicyStore()
    {
        var command = RouteCommandFormatter.NewRouteCommand("1.1.1.1/32", 12, "192.168.43.1", RouteStoreMode.ActiveStore);

        StringAssert.Contains(command, "New-NetRoute");
        StringAssert.Contains(command, "-DestinationPrefix '1.1.1.1/32'");
        StringAssert.Contains(command, "-InterfaceIndex 12");
        StringAssert.Contains(command, "-NextHop '192.168.43.1'");
        StringAssert.Contains(command, "-PolicyStore ActiveStore");
    }

    [TestMethod]
    public void RemoveRouteCommand_UsesConfirmFalse()
    {
        var command = RouteCommandFormatter.RemoveRouteCommand("1.1.1.1/32", 12, "192.168.43.1", RouteStoreMode.ActiveStore);

        StringAssert.Contains(command, "Remove-NetRoute");
        StringAssert.Contains(command, "-Confirm:$false");
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run:

```powershell
dotnet test tests\RoutePilot.Core.Tests\RoutePilot.Core.Tests.csproj --filter RouteCommandFormatterTests
```

Expected: FAIL because `RouteCommandFormatter` does not exist.

- [ ] **Step 3: Implement command formatter and service skeletons**

Create `src/RoutePilot.Core/Services/RouteCommandFormatter.cs`:

```csharp
using RoutePilot.Core.Models;

namespace RoutePilot.Core.Services;

public static class RouteCommandFormatter
{
    public static string NewRouteCommand(string destinationPrefix, int interfaceIndex, string nextHop, RouteStoreMode storeMode)
        => $"New-NetRoute -DestinationPrefix '{Escape(destinationPrefix)}' -InterfaceIndex {interfaceIndex} -NextHop '{Escape(nextHop)}' -RouteMetric 1 -PolicyStore {storeMode}";

    public static string RemoveRouteCommand(string destinationPrefix, int interfaceIndex, string nextHop, RouteStoreMode storeMode)
        => $"Remove-NetRoute -DestinationPrefix '{Escape(destinationPrefix)}' -InterfaceIndex {interfaceIndex} -NextHop '{Escape(nextHop)}' -PolicyStore {storeMode} -Confirm:$false -ErrorAction SilentlyContinue";

    public static string SetMetricCommand(int interfaceIndex, int metric)
        => $"Set-NetIPInterface -InterfaceIndex {interfaceIndex} -AddressFamily IPv4 -InterfaceMetric {metric}";

    private static string Escape(string value) => value.Replace("'", "''", StringComparison.Ordinal);
}
```

Create `src/RoutePilot.App/Services/PowerShellRunner.cs`:

```csharp
using System.Diagnostics;

namespace RoutePilot.App.Services;

public sealed record PowerShellResult(int ExitCode, string StandardOutput, string StandardError);

public sealed class PowerShellRunner
{
    public async Task<PowerShellResult> RunAsync(string command, CancellationToken cancellationToken)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            Arguments = $"-NoProfile -ExecutionPolicy Bypass -Command \"{command.Replace("\"", "\\\"", StringComparison.Ordinal)}\"",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        using var process = Process.Start(startInfo) ?? throw new InvalidOperationException("Failed to start powershell.exe.");
        var stdout = await process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderr = await process.StandardError.ReadToEndAsync(cancellationToken);
        await process.WaitForExitAsync(cancellationToken);
        return new PowerShellResult(process.ExitCode, stdout, stderr);
    }
}
```

Create `src/RoutePilot.App/Services/ElevationService.cs`:

```csharp
using System.Diagnostics;
using System.Security.Principal;

namespace RoutePilot.App.Services;

public static class ElevationService
{
    public static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static void RunPowerShellElevated(string command)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            Arguments = $"-NoProfile -ExecutionPolicy Bypass -Command \"{command.Replace("\"", "\\\"", StringComparison.Ordinal)}\"",
            Verb = "runas",
            UseShellExecute = true
        };
        Process.Start(startInfo);
    }
}
```

Create `src/RoutePilot.App/Services/WindowsNetworkService.cs`:

```csharp
using RoutePilot.Core.Models;
using RoutePilot.Core.Services;

namespace RoutePilot.App.Services;

public sealed class WindowsNetworkService
{
    private readonly PowerShellRunner _runner;

    public WindowsNetworkService(PowerShellRunner runner)
    {
        _runner = runner;
    }

    public Task<PowerShellResult> AddRouteAsync(string destinationPrefix, int interfaceIndex, string nextHop, RouteStoreMode storeMode, CancellationToken cancellationToken)
        => _runner.RunAsync(RouteCommandFormatter.NewRouteCommand(destinationPrefix, interfaceIndex, nextHop, storeMode), cancellationToken);

    public Task<PowerShellResult> RemoveRouteAsync(string destinationPrefix, int interfaceIndex, string nextHop, RouteStoreMode storeMode, CancellationToken cancellationToken)
        => _runner.RunAsync(RouteCommandFormatter.RemoveRouteCommand(destinationPrefix, interfaceIndex, nextHop, storeMode), cancellationToken);

    public Task<PowerShellResult> SetMetricAsync(int interfaceIndex, int metric, CancellationToken cancellationToken)
        => _runner.RunAsync(RouteCommandFormatter.SetMetricCommand(interfaceIndex, metric), cancellationToken);
}
```

- [ ] **Step 4: Run tests and build**

Run:

```powershell
dotnet test RoutePilot.sln
dotnet build src\RoutePilot.App\RoutePilot.App.csproj
```

Expected: PASS and build succeeds.

- [ ] **Step 5: Commit**

Run:

```powershell
git add src\RoutePilot.App tests\RoutePilot.Core.Tests
git commit -m "feat: add Windows route command layer"
```

---

### Task 6: Supervisor Service

**Files:**
- Create: `src/RoutePilot.Core/Services/INodeAddressResolver.cs`
- Create: `src/RoutePilot.Core/Services/SystemNodeAddressResolver.cs`
- Create: `src/RoutePilot.App/Services/SupervisorService.cs`
- Create: `tests/RoutePilot.Core.Tests/NodeAddressResolverTests.cs`

- [ ] **Step 1: Write failing resolver tests**

Create `tests/RoutePilot.Core.Tests/NodeAddressResolverTests.cs`:

```csharp
using RoutePilot.Core.Services;

namespace RoutePilot.Core.Tests;

[TestClass]
public sealed class NodeAddressResolverTests
{
    [TestMethod]
    public async Task ResolveAsync_ReturnsLiteralIpv4WithoutDnsLookup()
    {
        var resolver = new SystemNodeAddressResolver();

        var ips = await resolver.ResolveAsync("1.1.1.1", CancellationToken.None);

        CollectionAssert.AreEqual(new[] { "1.1.1.1" }, ips.ToArray());
    }

    [TestMethod]
    public async Task ResolveAsync_IgnoresIpv6Literal()
    {
        var resolver = new SystemNodeAddressResolver();

        var ips = await resolver.ResolveAsync("2606:4700:4700::1111", CancellationToken.None);

        Assert.AreEqual(0, ips.Count);
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run:

```powershell
dotnet test tests\RoutePilot.Core.Tests\RoutePilot.Core.Tests.csproj --filter NodeAddressResolverTests
```

Expected: FAIL because resolver does not exist.

- [ ] **Step 3: Implement resolver**

Create `src/RoutePilot.Core/Services/INodeAddressResolver.cs`:

```csharp
namespace RoutePilot.Core.Services;

public interface INodeAddressResolver
{
    Task<IReadOnlyList<string>> ResolveAsync(string host, CancellationToken cancellationToken);
}
```

Create `src/RoutePilot.Core/Services/SystemNodeAddressResolver.cs`:

```csharp
using System.Net;
using System.Net.Sockets;

namespace RoutePilot.Core.Services;

public sealed class SystemNodeAddressResolver : INodeAddressResolver
{
    public async Task<IReadOnlyList<string>> ResolveAsync(string host, CancellationToken cancellationToken)
    {
        if (IPAddress.TryParse(host, out var literal))
        {
            return literal.AddressFamily == AddressFamily.InterNetwork ? [literal.ToString()] : [];
        }

        var addresses = await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, cancellationToken);
        return addresses.Select(address => address.ToString()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }
}
```

- [ ] **Step 4: Implement supervisor service skeleton**

Create `src/RoutePilot.App/Services/SupervisorService.cs`:

```csharp
using RoutePilot.Core.Models;
using RoutePilot.Core.Services;

namespace RoutePilot.App.Services;

public sealed class SupervisorService
{
    private readonly WindowsNetworkService _network;
    private readonly INodeAddressResolver _resolver;
    private CancellationTokenSource? _loopCancellation;
    private Task? _loopTask;

    public bool IsRunning { get; private set; }
    public string LastStatus { get; private set; } = "Stopped";

    public SupervisorService(WindowsNetworkService network, INodeAddressResolver resolver)
    {
        _network = network;
        _resolver = resolver;
    }

    public void Start(RoutePilotConfig config, Func<string?> getHotspotGateway)
    {
        if (IsRunning)
        {
            return;
        }

        _loopCancellation = new CancellationTokenSource();
        var token = _loopCancellation.Token;
        IsRunning = true;
        LastStatus = "Supervisor running";
        _loopTask = Task.Run(async () =>
        {
            var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Max(3, config.SupervisorIntervalSeconds)));
            try
            {
                while (await timer.WaitForNextTickAsync(token))
                {
                    var gateway = getHotspotGateway();
                    if (string.IsNullOrWhiteSpace(gateway))
                    {
                        LastStatus = "Hotspot gateway unavailable";
                        continue;
                    }

                    await ReconcileOnceAsync(config, gateway, token);
                }
            }
            catch (OperationCanceledException)
            {
                LastStatus = "Supervisor stopped";
            }
            finally
            {
                timer.Dispose();
                IsRunning = false;
            }
        }, token);
    }

    public async Task StopAsync()
    {
        if (_loopCancellation is null)
        {
            return;
        }

        await _loopCancellation.CancelAsync();
        if (_loopTask is not null)
        {
            await _loopTask.ConfigureAwait(false);
        }

        _loopCancellation.Dispose();
        _loopCancellation = null;
        _loopTask = null;
        IsRunning = false;
        LastStatus = "Stopped";
    }

    public async Task<IReadOnlyList<RouteOperation>> ReconcileOnceAsync(RoutePilotConfig config, string hotspotGateway, CancellationToken cancellationToken)
    {
        var resolved = new Dictionary<Guid, IReadOnlyList<string>>();
        foreach (var node in config.Nodes.Where(node => node.Enabled))
        {
            resolved[node.Id] = await _resolver.ResolveAsync(node.Host, cancellationToken);
        }

        var operations = RouteReconciler.Plan(new RouteReconciliationInput(config, hotspotGateway, resolved, config.ManagedRoutes));
        foreach (var add in operations.OfType<RouteOperation.AddRoute>())
        {
            var result = await _network.AddRouteAsync(add.DestinationPrefix, add.InterfaceIndex, add.NextHop, add.StoreMode, cancellationToken);
            if (result.ExitCode == 0 && config.ManagedRoutes.All(route => route.DestinationPrefix != add.DestinationPrefix || route.NodeId != add.NodeId))
            {
                config.ManagedRoutes.Add(new ManagedRouteRecord(add.NodeId, add.DestinationPrefix, add.InterfaceIndex, add.NextHop, add.StoreMode, DateTimeOffset.UtcNow));
            }
        }

        foreach (var remove in operations.OfType<RouteOperation.RemoveRoute>())
        {
            await _network.RemoveRouteAsync(remove.DestinationPrefix, remove.InterfaceIndex, remove.NextHop, remove.StoreMode, cancellationToken);
            config.ManagedRoutes.RemoveAll(route => route.NodeId == remove.NodeId && route.DestinationPrefix == remove.DestinationPrefix);
        }

        LastStatus = $"{operations.Count} operation(s) planned";
        return operations;
    }
}
```

- [ ] **Step 5: Run tests and build**

Run:

```powershell
dotnet test RoutePilot.sln
dotnet build src\RoutePilot.App\RoutePilot.App.csproj
```

Expected: PASS and build succeeds.

- [ ] **Step 6: Commit**

Run:

```powershell
git add src tests
git commit -m "feat: add supervisor reconciliation service"
```

---

### Task 7: WPF Shell, Dashboard, Nodes, Policy, Diagnostics, Recovery

**Files:**
- Modify: `src/RoutePilot.App/App.xaml`
- Modify: `src/RoutePilot.App/App.xaml.cs`
- Modify: `src/RoutePilot.App/MainWindow.xaml`
- Modify: `src/RoutePilot.App/MainWindow.xaml.cs`
- Create: `src/RoutePilot.Core/ViewModels/MainViewModel.cs`
- Create: `src/RoutePilot.Core/ViewModels/RelayCommand.cs`

- [ ] **Step 1: Write a failing view model test**

Create `tests/RoutePilot.Core.Tests/MainViewModelTests.cs`:

```csharp
using RoutePilot.Core.ViewModels;

namespace RoutePilot.Core.Tests;

[TestClass]
public sealed class MainViewModelTests
{
    [TestMethod]
    public void AddNodeCommand_AddsEnabledNode()
    {
        var viewModel = new MainViewModel();
        viewModel.NewNodeName = "node";
        viewModel.NewNodeHost = "1.1.1.1";
        viewModel.NewNodePort = "443";

        viewModel.AddNodeCommand.Execute(null);

        Assert.AreEqual(1, viewModel.Config.Nodes.Count);
        Assert.AreEqual("node", viewModel.Config.Nodes[0].Name);
        Assert.AreEqual("1.1.1.1", viewModel.Config.Nodes[0].Host);
        Assert.AreEqual(443, viewModel.Config.Nodes[0].Port);
        Assert.IsTrue(viewModel.Config.Nodes[0].Enabled);
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run:

```powershell
dotnet test tests\RoutePilot.Core.Tests\RoutePilot.Core.Tests.csproj --filter MainViewModelTests
```

Expected: FAIL because view model does not exist.

- [ ] **Step 3: Implement view model and command**

Create `src/RoutePilot.Core/ViewModels/RelayCommand.cs`:

```csharp
using System.Windows.Input;

namespace RoutePilot.Core.ViewModels;

public sealed class RelayCommand : ICommand
{
    private readonly Action<object?> _execute;
    private readonly Predicate<object?>? _canExecute;

    public RelayCommand(Action<object?> execute, Predicate<object?>? canExecute = null)
    {
        _execute = execute;
        _canExecute = canExecute;
    }

    public event EventHandler? CanExecuteChanged;

    public bool CanExecute(object? parameter) => _canExecute?.Invoke(parameter) ?? true;

    public void Execute(object? parameter) => _execute(parameter);

    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}
```

Create `src/RoutePilot.Core/ViewModels/MainViewModel.cs`:

```csharp
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Input;
using RoutePilot.Core.Models;

namespace RoutePilot.Core.ViewModels;

public sealed class MainViewModel : INotifyPropertyChanged
{
    public RoutePilotConfig Config { get; } = new();

    public string NewNodeName { get; set; } = "";
    public string NewNodeHost { get; set; } = "";
    public string NewNodePort { get; set; } = "";
    public string StatusText { get; private set; } = "RoutePilot is ready.";

    public ICommand AddNodeCommand { get; }
    public ICommand RemoveSelectedNodeCommand { get; }

    public NodeConfig? SelectedNode { get; set; }

    public MainViewModel()
    {
        AddNodeCommand = new RelayCommand(_ => AddNode());
        RemoveSelectedNodeCommand = new RelayCommand(_ => RemoveSelectedNode(), _ => SelectedNode is not null);
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    private void AddNode()
    {
        if (string.IsNullOrWhiteSpace(NewNodeName) || string.IsNullOrWhiteSpace(NewNodeHost))
        {
            StatusText = "Node name and host are required.";
            OnPropertyChanged(nameof(StatusText));
            return;
        }

        int? port = int.TryParse(NewNodePort, out var parsedPort) ? parsedPort : null;
        Config.Nodes.Add(NodeConfig.Create(NewNodeName.Trim(), NewNodeHost.Trim(), port));
        StatusText = $"Added node {NewNodeName.Trim()}.";
        OnPropertyChanged(nameof(StatusText));
        OnPropertyChanged(nameof(Config));
    }

    private void RemoveSelectedNode()
    {
        if (SelectedNode is null)
        {
            return;
        }

        Config.Nodes.Remove(SelectedNode);
        SelectedNode = null;
        OnPropertyChanged(nameof(Config));
        OnPropertyChanged(nameof(SelectedNode));
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
}
```

- [ ] **Step 4: Implement WPF shell**

Replace `src/RoutePilot.App/MainWindow.xaml` with a compact tabbed engineering UI:

```xml
<Window x:Class="RoutePilot.App.MainWindow"
        xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="RoutePilot" Height="720" Width="1040" MinHeight="620" MinWidth="900"
        Background="#F5F7FA">
    <DockPanel>
        <Border DockPanel.Dock="Top" Padding="16" Background="#172033">
            <TextBlock Text="RoutePilot" Foreground="White" FontSize="22" FontWeight="SemiBold"/>
        </Border>
        <StatusBar DockPanel.Dock="Bottom">
            <TextBlock Text="{Binding StatusText}"/>
        </StatusBar>
        <TabControl Margin="12">
            <TabItem Header="Dashboard">
                <Grid Margin="16">
                    <Grid.ColumnDefinitions>
                        <ColumnDefinition Width="*"/>
                        <ColumnDefinition Width="*"/>
                    </Grid.ColumnDefinitions>
                    <StackPanel>
                        <TextBlock Text="Campus interface" FontSize="16" FontWeight="SemiBold"/>
                        <TextBox Margin="0,8,0,0" Text="{Binding Config.CampusInterfaceAlias, UpdateSourceTrigger=PropertyChanged}" />
                        <TextBlock Margin="0,18,0,0" Text="Hotspot interface" FontSize="16" FontWeight="SemiBold"/>
                        <TextBox Margin="0,8,0,0" Text="{Binding Config.HotspotInterfaceAlias, UpdateSourceTrigger=PropertyChanged}" />
                    </StackPanel>
                    <StackPanel Grid.Column="1" Margin="24,0,0,0">
                        <TextBlock Text="Policy" FontSize="16" FontWeight="SemiBold"/>
                        <TextBlock Margin="0,8,0,0" Text="Campus metric target"/>
                        <TextBox Text="{Binding Config.CampusMetric, UpdateSourceTrigger=PropertyChanged}"/>
                        <TextBlock Margin="0,12,0,0" Text="Hotspot metric target"/>
                        <TextBox Text="{Binding Config.HotspotMetric, UpdateSourceTrigger=PropertyChanged}"/>
                    </StackPanel>
                </Grid>
            </TabItem>
            <TabItem Header="Nodes">
                <Grid Margin="16">
                    <Grid.ColumnDefinitions>
                        <ColumnDefinition Width="2*"/>
                        <ColumnDefinition Width="*"/>
                    </Grid.ColumnDefinitions>
                    <DataGrid ItemsSource="{Binding Config.Nodes}" SelectedItem="{Binding SelectedNode}" AutoGenerateColumns="False">
                        <DataGrid.Columns>
                            <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="*"/>
                            <DataGridTextColumn Header="Host" Binding="{Binding Host}" Width="2*"/>
                            <DataGridTextColumn Header="Port" Binding="{Binding Port}" Width="Auto"/>
                            <DataGridCheckBoxColumn Header="Enabled" Binding="{Binding Enabled}" Width="Auto"/>
                        </DataGrid.Columns>
                    </DataGrid>
                    <StackPanel Grid.Column="1" Margin="18,0,0,0">
                        <TextBlock Text="Add node" FontSize="16" FontWeight="SemiBold"/>
                        <TextBlock Margin="0,12,0,0" Text="Name"/>
                        <TextBox Text="{Binding NewNodeName, UpdateSourceTrigger=PropertyChanged}"/>
                        <TextBlock Margin="0,12,0,0" Text="Host or IP"/>
                        <TextBox Text="{Binding NewNodeHost, UpdateSourceTrigger=PropertyChanged}"/>
                        <TextBlock Margin="0,12,0,0" Text="Port"/>
                        <TextBox Text="{Binding NewNodePort, UpdateSourceTrigger=PropertyChanged}"/>
                        <Button Margin="0,16,0,0" Content="Add node" Command="{Binding AddNodeCommand}"/>
                        <Button Margin="0,8,0,0" Content="Remove selected" Command="{Binding RemoveSelectedNodeCommand}"/>
                    </StackPanel>
                </Grid>
            </TabItem>
            <TabItem Header="Diagnostics">
                <TextBox Margin="16" Text="Diagnostics output will appear here." IsReadOnly="True" TextWrapping="Wrap" AcceptsReturn="True"/>
            </TabItem>
            <TabItem Header="Recovery">
                <StackPanel Margin="16">
                    <TextBlock Text="Recovery actions remove only RoutePilot-managed routes recorded in config."/>
                    <Button Margin="0,16,0,0" Width="220" HorizontalAlignment="Left" Content="Stop supervision"/>
                    <Button Margin="0,8,0,0" Width="220" HorizontalAlignment="Left" Content="Rollback managed routes"/>
                </StackPanel>
            </TabItem>
        </TabControl>
    </DockPanel>
</Window>
```

Replace `src/RoutePilot.App/MainWindow.xaml.cs` with:

```csharp
using System.Windows;
using RoutePilot.Core.ViewModels;

namespace RoutePilot.App;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        DataContext = new MainViewModel();
    }
}
```

- [ ] **Step 5: Run tests and build**

Run:

```powershell
dotnet test RoutePilot.sln
dotnet build src\RoutePilot.App\RoutePilot.App.csproj
```

Expected: PASS and build succeeds.

- [ ] **Step 6: Commit**

Run:

```powershell
git add src\RoutePilot.App tests\RoutePilot.Core.Tests
git commit -m "feat: add WPF control shell"
```

---

### Task 8: Tray Residency, Config Persistence, And README

**Files:**
- Modify: `src/RoutePilot.App/App.xaml.cs`
- Modify: `src/RoutePilot.App/MainWindow.xaml.cs`
- Modify: `src/RoutePilot.Core/ViewModels/MainViewModel.cs`
- Create: `src/RoutePilot.Core/Services/AppPaths.cs`
- Create: `src/RoutePilot.App/Services/TrayIconService.cs`
- Create: `README.md`

- [ ] **Step 1: Write failing path tests**

Create `tests/RoutePilot.Core.Tests/AppPathsTests.cs`:

```csharp
using RoutePilot.Core.Services;

namespace RoutePilot.Core.Tests;

[TestClass]
public sealed class AppPathsTests
{
    [TestMethod]
    public void ConfigPath_EndsWithRoutePilotConfigJson()
    {
        StringAssert.EndsWith(AppPaths.ConfigPath, Path.Combine("RoutePilot", "config.json"));
    }

    [TestMethod]
    public void LogPath_EndsWithRoutePilotEventsLog()
    {
        StringAssert.EndsWith(AppPaths.EventLogPath, Path.Combine("RoutePilot", "logs", "events.log"));
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run:

```powershell
dotnet test tests\RoutePilot.Core.Tests\RoutePilot.Core.Tests.csproj --filter AppPathsTests
```

Expected: FAIL because `AppPaths` does not exist.

- [ ] **Step 3: Implement app paths and tray service**

Create `src/RoutePilot.Core/Services/AppPaths.cs`:

```csharp
namespace RoutePilot.Core.Services;

public static class AppPaths
{
    public static string ConfigPath { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        "RoutePilot",
        "config.json");

    public static string EventLogPath { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "RoutePilot",
        "logs",
        "events.log");
}
```

Create `src/RoutePilot.App/Services/TrayIconService.cs`:

```csharp
using System.Windows;
using Forms = System.Windows.Forms;

namespace RoutePilot.App.Services;

public sealed class TrayIconService : IDisposable
{
    private readonly Window _window;
    private readonly Forms.NotifyIcon _notifyIcon;

    public TrayIconService(Window window)
    {
        _window = window;
        _notifyIcon = new Forms.NotifyIcon
        {
            Text = "RoutePilot",
            Icon = System.Drawing.SystemIcons.Shield,
            Visible = true,
            ContextMenuStrip = BuildMenu()
        };
        _notifyIcon.DoubleClick += (_, _) => ShowWindow();
    }

    private Forms.ContextMenuStrip BuildMenu()
    {
        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("Open", null, (_, _) => ShowWindow());
        menu.Items.Add("Exit", null, (_, _) =>
        {
            _notifyIcon.Visible = false;
            Application.Current.Shutdown();
        });
        return menu;
    }

    private void ShowWindow()
    {
        _window.Show();
        _window.WindowState = WindowState.Normal;
        _window.Activate();
    }

    public void Dispose()
    {
        _notifyIcon.Dispose();
    }
}
```

- [ ] **Step 4: Wire config persistence and tray**

Modify `src/RoutePilot.App/MainWindow.xaml.cs`:

```csharp
using System.Windows;
using RoutePilot.App.Services;
using RoutePilot.Core.Services;
using RoutePilot.Core.ViewModels;

namespace RoutePilot.App;

public partial class MainWindow : Window
{
    private readonly TrayIconService _trayIconService;
    private readonly MainViewModel _viewModel;

    public MainWindow()
    {
        InitializeComponent();
        _viewModel = new MainViewModel();
        DataContext = _viewModel;
        _trayIconService = new TrayIconService(this);
        Loaded += async (_, _) => await _viewModel.LoadAsync(AppPaths.ConfigPath);
        Closing += async (_, args) =>
        {
            args.Cancel = true;
            Hide();
            await ConfigStore.SaveAsync(AppPaths.ConfigPath, _viewModel.Config, CancellationToken.None);
        };
    }
}
```

Modify `src/RoutePilot.Core/ViewModels/MainViewModel.cs` by adding this method inside the class:

```csharp
public async Task LoadAsync(string configPath)
{
    var loaded = await RoutePilot.Core.Services.ConfigStore.LoadAsync(configPath, CancellationToken.None);
    Config.CampusInterfaceAlias = loaded.CampusInterfaceAlias;
    Config.CampusInterfaceIndex = loaded.CampusInterfaceIndex;
    Config.HotspotInterfaceAlias = loaded.HotspotInterfaceAlias;
    Config.HotspotInterfaceIndex = loaded.HotspotInterfaceIndex;
    Config.CampusMetric = loaded.CampusMetric;
    Config.HotspotMetric = loaded.HotspotMetric;
    Config.StoreMode = loaded.StoreMode;
    Config.Nodes.Clear();
    Config.Nodes.AddRange(loaded.Nodes);
    Config.ManagedRoutes.Clear();
    Config.ManagedRoutes.AddRange(loaded.ManagedRoutes);
    OnPropertyChanged(nameof(Config));
}
```

If `OnPropertyChanged` is private, keep `LoadAsync` inside the same class so it can call it.

- [ ] **Step 5: Add README**

Create `README.md`:

```markdown
# RoutePilot

RoutePilot is a Windows desktop tool for managing a two-uplink local route setup:

- campus wired network as the default route
- phone hotspot Wi-Fi as the route for proxy node connections
- v2rayN/TUN remains responsible for application traffic classification

RoutePilot does not modify campus network behavior, obfuscate traffic, or edit v2rayN profiles in the first version.

## Build

```powershell
dotnet build RoutePilot.sln
```

## Test

```powershell
dotnet test RoutePilot.sln
```

## Run

```powershell
dotnet run --project src\RoutePilot.App\RoutePilot.App.csproj
```

Route and metric changes may require administrator permission. The first version defaults to temporary route changes and records managed routes in `%APPDATA%\RoutePilot\config.json`.
```

- [ ] **Step 6: Run tests and build**

Run:

```powershell
dotnet test RoutePilot.sln
dotnet build src\RoutePilot.App\RoutePilot.App.csproj
```

Expected: PASS and build succeeds.

- [ ] **Step 7: Commit**

Run:

```powershell
git add README.md src tests
git commit -m "feat: add tray persistence and docs"
```

---

### Task 9: Final Verification And Output Package

**Files:**
- Create: `outputs/RoutePilot-build-notes.md`
- Create: `outputs/RoutePilot-source.zip`

- [ ] **Step 1: Run full verification**

Run:

```powershell
dotnet test RoutePilot.sln
dotnet build RoutePilot.sln -c Release
```

Expected: PASS and Release build succeeds.

- [ ] **Step 2: Publish app**

Run:

```powershell
dotnet publish src\RoutePilot.App\RoutePilot.App.csproj -c Release -o outputs\RoutePilot-publish
```

Expected: `outputs\RoutePilot-publish\RoutePilot.App.exe` exists.

- [ ] **Step 3: Write build notes**

Create `outputs/RoutePilot-build-notes.md`:

```markdown
# RoutePilot Build Notes

## Contents

- `RoutePilot-publish/`: published Windows desktop app
- `RoutePilot-source.zip`: source snapshot

## Verification

- `dotnet test RoutePilot.sln`
- `dotnet build RoutePilot.sln -c Release`
- `dotnet publish src\RoutePilot.App\RoutePilot.App.csproj -c Release -o outputs\RoutePilot-publish`

## Safety

RoutePilot defaults to temporary route management. Administrator permission may be required for route and metric changes. The app is designed to manage only routes recorded in its own configuration.
```

- [ ] **Step 4: Create source archive**

Run:

```powershell
Compress-Archive -Path src,tests,docs,README.md,RoutePilot.sln -DestinationPath outputs\RoutePilot-source.zip -Force
```

Expected: `outputs\RoutePilot-source.zip` exists.

- [ ] **Step 5: Commit verification artifacts except published binaries**

Run:

```powershell
git add outputs\RoutePilot-build-notes.md
git commit -m "docs: add RoutePilot build notes"
```

Do not commit `outputs\RoutePilot-publish` or `outputs\RoutePilot-source.zip`.

---

## Self-Review

Spec coverage:

- WPF foreground control panel: Tasks 7 and 8.
- Tray residency: Task 8.
- Core route model and `/32` route reconciliation: Tasks 2 and 3.
- DNS resolution for node hosts: Task 6.
- Temporary route apply/remove command layer: Task 5.
- Background route restoration: Task 6 provides `Start`, `StopAsync`, and `ReconcileOnceAsync`.
- Config and logs: Task 4 and Task 8.
- Recovery page: Task 7 provides the visible rollback surface; Task 5 and Task 6 provide the command and reconciliation pieces used by rollback.
- Tests: Tasks 1-8 include failing-first tests for core behavior.

Explicit later milestones outside this plan:

- Packaged installer.
- Signed helper executable.
- Windows service mode before user login.
- Automatic v2rayN profile editing.
- IPv6 route management.
