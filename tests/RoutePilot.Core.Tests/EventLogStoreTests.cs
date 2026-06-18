using RoutePilot.Core.Services;

namespace RoutePilot.Core.Tests;

[TestClass]
[DoNotParallelize]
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

    [TestMethod]
    public async Task AppendAsync_WritesFilenameOnlyPath()
    {
        await InTemporaryCurrentDirectoryAsync(async () =>
        {
            await EventLogStore.AppendAsync("events.log", "route added", CancellationToken.None);

            var text = await File.ReadAllTextAsync("events.log");
            StringAssert.Contains(text, "route added");
            StringAssert.Contains(text, "Z");
        });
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
