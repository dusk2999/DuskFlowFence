using RoutePilot.Core.Models;
using RoutePilot.Core.Services;

namespace RoutePilot.Core.Tests;

[TestClass]
[DoNotParallelize]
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
        Assert.HasCount(1, loaded.Nodes);
        Assert.AreEqual("1.1.1.1", loaded.Nodes[0].Host);
    }

    [TestMethod]
    public async Task SaveAndLoadAsync_RoundTripsFilenameOnlyPath()
    {
        var config = new RoutePilotConfig
        {
            CampusInterfaceAlias = "Ethernet",
            HotspotInterfaceAlias = "Wi-Fi"
        };

        await InTemporaryCurrentDirectoryAsync(async () =>
        {
            await ConfigStore.SaveAsync("config.json", config, CancellationToken.None);
            var loaded = await ConfigStore.LoadAsync("config.json", CancellationToken.None);

            Assert.AreEqual("Ethernet", loaded.CampusInterfaceAlias);
            Assert.AreEqual("Wi-Fi", loaded.HotspotInterfaceAlias);
        });
    }

    [TestMethod]
    public async Task SaveAsync_OverwritesFilenameOnlyConfig()
    {
        await InTemporaryCurrentDirectoryAsync(async () =>
        {
            await ConfigStore.SaveAsync(
                "config.json",
                new RoutePilotConfig { CampusInterfaceAlias = "Old" },
                CancellationToken.None);
            await ConfigStore.SaveAsync(
                "config.json",
                new RoutePilotConfig { CampusInterfaceAlias = "New" },
                CancellationToken.None);

            var loaded = await ConfigStore.LoadAsync("config.json", CancellationToken.None);

            Assert.AreEqual("New", loaded.CampusInterfaceAlias);
        });
    }

    [TestMethod]
    public async Task LoadAsync_ReturnsDefaultConfig_WhenFileDoesNotExist()
    {
        var path = Path.Combine(Path.GetTempPath(), $"routepilot-{Guid.NewGuid():N}", "missing.json");

        var loaded = await ConfigStore.LoadAsync(path, CancellationToken.None);

        Assert.AreEqual(10, loaded.CampusMetric);
        Assert.AreEqual(80, loaded.HotspotMetric);
    }

    [TestMethod]
    public async Task LoadAsync_ReturnsDefaultConfig_WhenFileContainsNull()
    {
        var directory = Path.Combine(Path.GetTempPath(), $"routepilot-{Guid.NewGuid():N}");
        var path = Path.Combine(directory, "config.json");
        Directory.CreateDirectory(directory);
        await File.WriteAllTextAsync(path, "null");

        var loaded = await ConfigStore.LoadAsync(path, CancellationToken.None);

        Assert.AreEqual(10, loaded.CampusMetric);
        Assert.AreEqual(80, loaded.HotspotMetric);
    }

    private static async Task InTemporaryCurrentDirectoryAsync(Func<Task> action)
    {
        var originalDirectory = Environment.CurrentDirectory;
        var directory = Path.Combine(Path.GetTempPath(), $"routepilot-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);

        try
        {
            Environment.CurrentDirectory = directory;
            await action();
        }
        finally
        {
            Environment.CurrentDirectory = originalDirectory;
            Directory.Delete(directory, recursive: true);
        }
    }
}
