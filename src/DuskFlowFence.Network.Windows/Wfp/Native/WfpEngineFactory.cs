namespace DuskFlowFence.Network.Windows.Wfp.Native;

internal static class WfpEngineFactory
{
    internal static SafeWfpEngineHandle Open(string displayName, bool dynamicSession)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(displayName);
        WfpNativeLayout.Validate();

        using var arena = new UnmanagedArena();
        var session = new FwpmSession0
        {
            SessionKey = Guid.NewGuid(),
            DisplayData = new FwpmDisplayData0
            {
                Name = arena.AllocateString(displayName),
                Description = arena.AllocateString(
                    dynamicSession
                        ? "DuskFlowFence dynamic WFP session"
                        : "DuskFlowFence read-only WFP inspection session"),
            },
            Flags = dynamicSession ? WfpNativeConstants.SessionFlagDynamic : 0,
            TransactionWaitTimeoutMilliseconds = 5_000,
        };

        var error = WfpNativeMethods.FwpmEngineOpen0(
            serverName: null,
            WfpNativeConstants.RpcAuthenticationWinNt,
            authenticationIdentity: IntPtr.Zero,
            in session,
            out var rawHandle);

        if (error != 0)
        {
            if (rawHandle != IntPtr.Zero)
            {
                _ = WfpNativeMethods.FwpmEngineClose0(rawHandle);
            }

            throw new WfpNativeException("FwpmEngineOpen0", error);
        }

        if (rawHandle == IntPtr.Zero || rawHandle == new IntPtr(-1))
        {
            throw new InvalidOperationException(
                "FwpmEngineOpen0 reported success but returned an invalid engine handle.");
        }

        return new SafeWfpEngineHandle(rawHandle);
    }
}
