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
