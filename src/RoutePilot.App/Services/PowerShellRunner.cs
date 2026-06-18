using System.Diagnostics;

namespace RoutePilot.App.Services;

public sealed record PowerShellResult(int ExitCode, string StandardOutput, string StandardError);

public sealed class PowerShellRunner
{
    public async Task<PowerShellResult> RunAsync(string command, CancellationToken cancellationToken)
    {
        var startInfo = PowerShellStartInfo.Create(command);
        startInfo.RedirectStandardOutput = true;
        startInfo.RedirectStandardError = true;
        startInfo.UseShellExecute = false;
        startInfo.CreateNoWindow = true;

        using var process = Process.Start(startInfo) ?? throw new InvalidOperationException("Failed to start powershell.exe.");
        var stdoutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderrTask = process.StandardError.ReadToEndAsync(cancellationToken);
        var waitTask = process.WaitForExitAsync(cancellationToken);

        try
        {
            await Task.WhenAll(stdoutTask, stderrTask, waitTask);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            KillProcessTree(process);
            throw;
        }

        return new PowerShellResult(process.ExitCode, await stdoutTask, await stderrTask);
    }

    private static void KillProcessTree(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException or System.ComponentModel.Win32Exception)
        {
        }
    }
}

internal static class PowerShellStartInfo
{
    public static ProcessStartInfo Create(string command)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = "powershell.exe"
        };

        startInfo.ArgumentList.Add("-NoProfile");
        startInfo.ArgumentList.Add("-ExecutionPolicy");
        startInfo.ArgumentList.Add("Bypass");
        startInfo.ArgumentList.Add("-Command");
        startInfo.ArgumentList.Add(command);

        return startInfo;
    }
}
