using System.Reflection;
using Microsoft.Extensions.Hosting;

namespace DuskFlowFence.Service;

internal static class ServiceHostBootstrap
{
    internal static HostApplicationBuilder CreateEmpty(string contentRoot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(contentRoot);
        if (!Path.IsPathFullyQualified(contentRoot))
        {
            throw new ArgumentException(
                "The service content root must be absolute.",
                nameof(contentRoot));
        }

        return Host.CreateEmptyApplicationBuilder(new HostApplicationBuilderSettings
        {
            ApplicationName = Assembly.GetExecutingAssembly().GetName().Name,
            ContentRootPath = Path.GetFullPath(contentRoot),
            EnvironmentName = Environments.Production,
            DisableDefaults = true,
        });
    }
}
