namespace DuskFlowFence.Service;

public class Worker(ILogger<Worker> logger) : BackgroundService
{
    private static readonly Action<ILogger, Exception?> LogScaffoldWarning =
        LoggerMessage.Define(
            LogLevel.Warning,
            new EventId(1000, "ScaffoldOnly"),
            "DuskFlowFence Service 当前只是开发骨架，不会修改网络配置或提供保护。");

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        LogScaffoldWarning(logger, null);

        await Task.Delay(Timeout.InfiniteTimeSpan, stoppingToken);
    }
}
