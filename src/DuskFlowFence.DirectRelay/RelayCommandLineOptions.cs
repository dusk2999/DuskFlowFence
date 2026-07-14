namespace DuskFlowFence.DirectRelay;

public sealed record RelayCommandLineOptions(string? SessionConfigurationPath, bool ShowHelp)
{
    public const string Usage = """
        DuskFlowFence.DirectRelay --session-config <protected-json>

        Options:
          --session-config <path>  ACL-protected strict JSON session configuration
          --help                   Show this help

        Credentials, interface bindings and DNS Broker settings are accepted only through
        the protected session configuration; putting secrets on the command line is forbidden.
        SOCKS5 RFC1929 authentication, TCP CONNECT and UDP ASSOCIATE are supported.
        """;

    public static RelayCommandLineOptions Parse(IReadOnlyList<string> arguments)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        string? sessionConfigurationPath = null;
        var showHelp = false;

        for (var index = 0; index < arguments.Count; index++)
        {
            var argument = arguments[index];
            switch (argument)
            {
                case "--help":
                case "-h":
                    showHelp = true;
                    break;
                case "--session-config":
                    if (sessionConfigurationPath is not null)
                    {
                        throw new RelayCommandLineException("--session-config 只能提供一次。");
                    }

                    sessionConfigurationPath = ReadValue(arguments, ref index, argument);
                    break;
                default:
                    throw new RelayCommandLineException(
                        "存在未知参数；Direct Relay 不回显未知命令行内容，以避免意外泄露凭据。");
            }
        }

        if (!showHelp && string.IsNullOrWhiteSpace(sessionConfigurationPath))
        {
            throw new RelayCommandLineException(
                "必须提供 --session-config；Direct Relay 不从命令行接收凭据或出口设置。");
        }

        return new RelayCommandLineOptions(sessionConfigurationPath, showHelp);
    }

    private static string ReadValue(IReadOnlyList<string> arguments, ref int index, string argument)
    {
        index++;
        if (index >= arguments.Count || string.IsNullOrWhiteSpace(arguments[index]))
        {
            throw new RelayCommandLineException($"参数 {argument} 缺少值。");
        }

        return arguments[index];
    }
}

public sealed class RelayCommandLineException : Exception
{
    public RelayCommandLineException(string message)
        : base(message)
    {
    }
}
