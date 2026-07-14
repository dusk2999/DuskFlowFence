using System.ComponentModel;
using System.Runtime.InteropServices;
using DuskFlowFence.Network.Windows.Wfp.Native;

namespace DuskFlowFence.Network.Windows.Wfp;

public sealed class WfpNativeException : Exception
{
    internal WfpNativeException(string operation, uint nativeErrorCode)
        : base(BuildMessage(operation, nativeErrorCode))
    {
        Operation = operation;
        NativeErrorCode = nativeErrorCode;
    }

    public string Operation { get; }

    public uint NativeErrorCode { get; }

    public bool IsAccessDenied => NativeErrorCode is
        WfpNativeConstants.ErrorAccessDenied or
        WfpNativeConstants.HResultAccessDenied;

    public bool IsOwnershipConflict =>
        NativeErrorCode == WfpNativeConstants.FwpErrorAlreadyExists;

    private static string BuildMessage(string operation, uint nativeErrorCode)
    {
        var systemMessage = GetSystemMessage(nativeErrorCode);
        return $"{operation} failed with 0x{nativeErrorCode:X8}: {systemMessage}";
    }

    private static string GetSystemMessage(uint nativeErrorCode)
    {
        try
        {
            if ((nativeErrorCode & 0x80000000) != 0)
            {
                return Marshal.GetExceptionForHR(unchecked((int)nativeErrorCode))?.Message ??
                    "Unknown WFP HRESULT.";
            }

            return new Win32Exception(unchecked((int)nativeErrorCode)).Message;
        }
        catch (Exception exception) when (
            exception is ArgumentException or InvalidOperationException)
        {
            return "No system message is available for this WFP error.";
        }
    }
}

public sealed class WfpTransactionException : Exception
{
    internal WfpTransactionException(
        Exception transactionFailure,
        uint abortErrorCode)
        : base(
            $"A WFP transaction failed and its abort also failed with " +
            $"0x{abortErrorCode:X8}; closing the dynamic session is required for cleanup.",
            transactionFailure)
    {
        AbortErrorCode = abortErrorCode;
    }

    public uint AbortErrorCode { get; }
}

internal static class WfpNativeError
{
    internal static void ThrowIfFailed(uint errorCode, string operation)
    {
        if (errorCode != 0)
        {
            throw new WfpNativeException(operation, errorCode);
        }
    }
}
