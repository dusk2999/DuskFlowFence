using System.Diagnostics;

namespace DuskFlowFence.Tests.Leak;

internal sealed record ProcessRunResult(int ExitCode, string StandardOutput, string StandardError);

internal static class PktmonRunner
{
    public static string ExecutablePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.System),
        "pktmon.exe");

    public static async ValueTask<ProcessRunResult> RunAsync(
        IEnumerable<string> arguments,
        CancellationToken cancellationToken)
    {
        if (!File.Exists(ExecutablePath))
        {
            throw new FileNotFoundException(
                "当前 Windows 未提供 pktmon.exe。",
                ExecutablePath);
        }

        var startInfo = new ProcessStartInfo
        {
            FileName = ExecutablePath,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (var argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("无法启动 pktmon.exe。");
        var output = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var error = process.StandardError.ReadToEndAsync(cancellationToken);
        await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        return new ProcessRunResult(
            process.ExitCode,
            await output.ConfigureAwait(false),
            await error.ConfigureAwait(false));
    }

    public static async ValueTask<ProcessRunResult> RequireSuccessAsync(
        IEnumerable<string> arguments,
        CancellationToken cancellationToken)
    {
        var result = await RunAsync(arguments, cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0)
        {
            throw new InvalidOperationException(
                $"PktMon 命令失败（退出码 {result.ExitCode}）：{result.StandardError}{result.StandardOutput}");
        }

        return result;
    }
}
