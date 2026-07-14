using System.ComponentModel;
using System.Security.Principal;
using System.ServiceProcess;

namespace DuskFlowFence.Maintenance;

internal sealed class WindowsAdministratorProbe : IAdministratorProbe
{
    public bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(
            WindowsBuiltInRole.Administrator);
    }
}

internal sealed class WindowsMaintenanceServiceController :
    IMaintenanceServiceController
{
    private const int ServiceDoesNotExist = 1060;

    public ValueTask<MaintenanceServiceSnapshot> InspectAsync(
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var controller = new ServiceController(
            WindowsServiceMaintenance.ServiceName);
        try
        {
            controller.Refresh();
            return ValueTask.FromResult(new MaintenanceServiceSnapshot(
                Map(controller.Status),
                controller.CanStop,
                controller.Status.ToString()));
        }
        catch (InvalidOperationException exception)
            when (exception.InnerException is Win32Exception
            {
                NativeErrorCode: ServiceDoesNotExist,
            })
        {
            return ValueTask.FromResult(new MaintenanceServiceSnapshot(
                MaintenanceServiceState.Missing,
                CanStop: false,
                "服务未安装"));
        }
    }

    public async ValueTask<MaintenanceServiceSnapshot> StopAndWaitAsync(
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await WindowsServiceMaintenance.StopAsync(timeout).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        return await InspectAsync(cancellationToken).ConfigureAwait(false);
    }

    private static MaintenanceServiceState Map(ServiceControllerStatus status)
    {
        return status switch
        {
            ServiceControllerStatus.Stopped => MaintenanceServiceState.Stopped,
            ServiceControllerStatus.Running => MaintenanceServiceState.Running,
            ServiceControllerStatus.StartPending => MaintenanceServiceState.StartPending,
            ServiceControllerStatus.StopPending => MaintenanceServiceState.StopPending,
            ServiceControllerStatus.Paused => MaintenanceServiceState.Paused,
            ServiceControllerStatus.PausePending => MaintenanceServiceState.PausePending,
            ServiceControllerStatus.ContinuePending => MaintenanceServiceState.ContinuePending,
            _ => MaintenanceServiceState.Unknown,
        };
    }
}
