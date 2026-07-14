using System.Security.Principal;

namespace DuskFlowFence.App;

internal sealed class SingleInstanceGuard : IDisposable
{
    internal const string InstallerGuardMutexName =
        @"Global\DuskFlowFence.AppRunning";

    private readonly Mutex _mutex;
    private readonly Mutex _installerGuard;

    private SingleInstanceGuard(Mutex mutex, Mutex installerGuard)
    {
        _mutex = mutex;
        _installerGuard = installerGuard;
    }

    public static bool TryAcquire(out SingleInstanceGuard? guard)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User?.Value ?? "UnknownUser";
        var safeSid = string.Concat(sid.Where(character =>
            char.IsAsciiLetterOrDigit(character) || character is '-' or '_'));
        var mutex = new Mutex(
            initiallyOwned: true,
            $"Local\\DuskFlowFence.App.{safeSid}",
            out var createdNew);
        if (!createdNew)
        {
            mutex.Dispose();
            guard = null;
            return false;
        }

        Mutex installerGuard;
        try
        {
            // This fixed cross-session mutex is intentionally not owned. Every
            // running App keeps one handle open so Inno Setup can refuse an
            // install or uninstall before mutating the service or files.
            installerGuard = new Mutex(
                initiallyOwned: false,
                InstallerGuardMutexName);
        }
        catch
        {
            try
            {
                mutex.ReleaseMutex();
            }
            catch (ApplicationException)
            {
            }

            mutex.Dispose();
            throw;
        }

        guard = new SingleInstanceGuard(mutex, installerGuard);
        return true;
    }

    public void Dispose()
    {
        try
        {
            _mutex.ReleaseMutex();
        }
        catch (ApplicationException)
        {
        }

        _mutex.Dispose();
        _installerGuard.Dispose();
    }
}
