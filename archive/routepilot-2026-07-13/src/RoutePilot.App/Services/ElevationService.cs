using System.Diagnostics;
using System.Security.Principal;

namespace RoutePilot.App.Services;

public static class ElevationService
{
    public static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static void RunPowerShellElevated(string command)
    {
        var startInfo = PowerShellStartInfo.Create(command);
        startInfo.Verb = "runas";
        startInfo.UseShellExecute = true;

        Process.Start(startInfo);
    }
}
