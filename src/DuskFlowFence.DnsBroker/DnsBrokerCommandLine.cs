namespace DuskFlowFence.DnsBroker;

public sealed class DnsBrokerCommandLineException : Exception
{
    public DnsBrokerCommandLineException(string message)
        : base(message)
    {
    }
}

public sealed record DnsBrokerCommandLine(string? SessionConfigurationPath, bool ShowHelp)
{
    public const string Usage = "用法: DuskFlowFence.DnsBroker --session-config <受限会话配置文件>";

    public static DnsBrokerCommandLine Parse(IReadOnlyList<string> arguments)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        if (arguments.Count == 1 && arguments[0] is "--help" or "-h")
        {
            return new DnsBrokerCommandLine(null, true);
        }

        if (arguments.Count != 2 || !string.Equals(arguments[0], "--session-config", StringComparison.Ordinal))
        {
            throw new DnsBrokerCommandLineException(
                "DNS Broker 只接受会话配置文件路径；网络端点或凭据不得通过命令行传递。");
        }

        if (string.IsNullOrWhiteSpace(arguments[1]))
        {
            throw new DnsBrokerCommandLineException("会话配置文件路径不能为空。");
        }

        return new DnsBrokerCommandLine(arguments[1], false);
    }
}
