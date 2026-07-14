using System.Runtime.InteropServices;
using DuskFlowFence.Network.Abstractions.Wfp;

namespace DuskFlowFence.Network.Windows.Wfp.Native;

internal sealed class WfpApplicationIdResolver
{
    private readonly Dictionary<string, byte[]> _cache =
        new(StringComparer.OrdinalIgnoreCase);

    internal byte[] Resolve(WfpApplicationPath application)
    {
        ArgumentNullException.ThrowIfNull(application);
        if (_cache.TryGetValue(application.Value, out var cached))
        {
            return cached;
        }

        var error = WfpNativeMethods.FwpmGetAppIdFromFileName0(
            application.Value,
            out var nativeApplicationId);
        WfpNativeError.ThrowIfFailed(
            error,
            $"FwpmGetAppIdFromFileName0({application.Value})");

        if (nativeApplicationId == IntPtr.Zero)
        {
            throw new InvalidOperationException(
                "FwpmGetAppIdFromFileName0 returned a null application identifier.");
        }

        try
        {
            var blob = Marshal.PtrToStructure<FwpByteBlob>(nativeApplicationId);
            if (blob.Size == 0 || blob.Data == IntPtr.Zero || blob.Size > int.MaxValue)
            {
                throw new InvalidOperationException(
                    "WFP returned an invalid application identifier blob.");
            }

            var result = new byte[blob.Size];
            Marshal.Copy(blob.Data, result, 0, result.Length);
            _cache.Add(application.Value, result);
            return result;
        }
        finally
        {
            WfpNativeMethods.FwpmFreeMemory0(ref nativeApplicationId);
        }
    }
}
