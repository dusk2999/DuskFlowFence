using System.Diagnostics;
using System.Reflection;
using System.Security.Principal;
using DuskFlowFence.App.Core;

namespace DuskFlowFence.App;

internal sealed class WindowsClientProcessIdentitySource : IClientProcessIdentitySource
{
    public ClientProcessIdentity GetCurrent()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User?.Value
            ?? throw new InvalidOperationException("无法取得当前 Windows 用户 SID。");
        using var process = Process.GetCurrentProcess();
        var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString()
            ?? "0.0.0";
        return new ClientProcessIdentity(
            version,
            Environment.ProcessId,
            process.SessionId,
            sid);
    }
}
