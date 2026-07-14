using System.ComponentModel;
using System.Diagnostics;
using DuskFlowFence.V2rayN.Abstractions.Supervision;

namespace DuskFlowFence.CoreShim;

public sealed class SupervisedCoreProcessHost(Stream standardOutput, Stream standardError) : ISupervisedCoreProcessHost
{
    public async Task<int> RunAsync(
        string executablePath,
        IReadOnlyList<string> arguments,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        ArgumentNullException.ThrowIfNull(arguments);

        using var process = new Process
        {
            StartInfo = CreateStartInfo(executablePath, arguments),
            EnableRaisingEvents = true,
        };
        using var job = WindowsKillOnCloseJob.Create();

        try
        {
            if (!process.Start())
            {
                throw new CoreSupervisionException("core_start_failed", "The approved core process did not start.");
            }

            try
            {
                job.Add(process);
            }
            catch
            {
                TryTerminate(process);
                throw;
            }

            var copyOutput = process.StandardOutput.BaseStream.CopyToAsync(standardOutput, CancellationToken.None);
            var copyError = process.StandardError.BaseStream.CopyToAsync(standardError, CancellationToken.None);

            try
            {
                await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                try
                {
                    job.Terminate(exitCode: 130);
                }
                catch (Win32Exception)
                {
                    job.Dispose();
                    TryTerminate(process);
                }

                await process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
                await Task.WhenAll(copyOutput, copyError).ConfigureAwait(false);
                throw;
            }

            await Task.WhenAll(copyOutput, copyError).ConfigureAwait(false);
            return process.ExitCode;
        }
        catch (Win32Exception exception)
        {
            throw new CoreSupervisionException("core_process_failure", "The approved core process could not be supervised.", exception);
        }
    }

    private static ProcessStartInfo CreateStartInfo(string executablePath, IReadOnlyList<string> arguments)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = Path.GetFullPath(executablePath),
            WorkingDirectory = Path.GetDirectoryName(Path.GetFullPath(executablePath))!,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };

        foreach (var argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        foreach (var variable in CoreShimEnvironmentVariables.All)
        {
            startInfo.Environment.Remove(variable);
        }

        return startInfo;
    }

    private static void TryTerminate(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (InvalidOperationException)
        {
        }
        catch (Win32Exception)
        {
        }
    }
}
