using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using DuskFlowFence.V2rayN.Abstractions.Supervision;

namespace DuskFlowFence.CoreShim;

[SupportedOSPlatform("windows")]
public sealed class WindowsCoreProcessIdentitySource : ICoreProcessIdentitySource
{
    public CoreProcessIdentity Capture()
    {
        var executablePath = Environment.ProcessPath;
        var sid = WindowsIdentity.GetCurrent(TokenAccessLevels.Query).User?.Value;
        if (string.IsNullOrWhiteSpace(executablePath) || string.IsNullOrWhiteSpace(sid))
        {
            throw new CoreSupervisionException("process_identity_unavailable", "The CoreShim process identity is unavailable.");
        }

        return new CoreProcessIdentity(
            Environment.ProcessId,
            GetParentProcessId(),
            Path.GetFullPath(executablePath),
            sid);
    }

    private static int GetParentProcessId()
    {
        using var process = Process.GetCurrentProcess();
        var status = NtQueryInformationProcess(
            process.Handle,
            processInformationClass: 0,
            out var information,
            Marshal.SizeOf<ProcessBasicInformation>(),
            out _);
        if (status != 0)
        {
            throw new CoreSupervisionException("parent_process_unavailable", "The CoreShim parent process identity is unavailable.");
        }

        return checked((int)information.InheritedFromUniqueProcessId);
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(
        IntPtr processHandle,
        int processInformationClass,
        out ProcessBasicInformation processInformation,
        int processInformationLength,
        out int returnLength);

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessBasicInformation
    {
        public IntPtr Reserved1;
        public IntPtr PebBaseAddress;
        public IntPtr Reserved2First;
        public IntPtr Reserved2Second;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }
}
