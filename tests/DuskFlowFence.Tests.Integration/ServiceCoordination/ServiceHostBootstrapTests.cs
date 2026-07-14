using Microsoft.Extensions.Configuration.Json;

namespace DuskFlowFence.Tests.Integration.ServiceCoordination;

[TestClass]
public sealed class ServiceHostBootstrapTests
{
    [TestMethod]
    public void MalformedAppSettingsCannotRunBeforeDurableRecovery()
    {
        var directory = Path.Combine(
            Path.GetTempPath(),
            $"dff-host-bootstrap-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        try
        {
            File.WriteAllText(
                Path.Combine(directory, "appsettings.json"),
                "{ definitely-not-json");

            var builder = DuskFlowFence.Service.ServiceHostBootstrap.CreateEmpty(
                directory);

            Assert.IsFalse(
                builder.Configuration.Sources.Any(
                    static source => source is JsonConfigurationSource),
                "The pre-recovery host must not load JSON configuration sources.");
            using var host = builder.Build();
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [TestMethod]
    public void RelativeContentRootIsRejectedWithoutFilesystemAccess()
    {
        Assert.ThrowsExactly<ArgumentException>(() =>
            DuskFlowFence.Service.ServiceHostBootstrap.CreateEmpty("relative"));
    }
}
