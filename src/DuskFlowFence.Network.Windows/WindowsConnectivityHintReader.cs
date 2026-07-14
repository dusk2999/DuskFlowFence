using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using DuskFlowFence.Network.Abstractions;

namespace DuskFlowFence.Network.Windows;

[SupportedOSPlatform("windows")]
internal interface IWindowsConnectivityHintReader
{
    NetworkConnectivityLevelHint Read(uint interfaceIndex);
}

[SupportedOSPlatform("windows")]
internal sealed partial class WindowsConnectivityHintReader : IWindowsConnectivityHintReader
{
    public NetworkConnectivityLevelHint Read(uint interfaceIndex)
    {
        if (interfaceIndex == 0)
        {
            return NetworkConnectivityLevelHint.Unknown;
        }

        try
        {
            var error = GetNetworkConnectivityHintForInterface(
                interfaceIndex,
                out var hint);
            return MapNativeResult(error, hint.ConnectivityLevel);
        }
        catch (DllNotFoundException)
        {
            return NetworkConnectivityLevelHint.Unknown;
        }
        catch (EntryPointNotFoundException)
        {
            return NetworkConnectivityLevelHint.Unknown;
        }
        catch (BadImageFormatException)
        {
            return NetworkConnectivityLevelHint.Unknown;
        }
        catch (MarshalDirectiveException)
        {
            return NetworkConnectivityLevelHint.Unknown;
        }
    }

    internal static NetworkConnectivityLevelHint MapNativeResult(
        uint nativeErrorCode,
        int nativeConnectivityLevel)
    {
        if (nativeErrorCode != 0)
        {
            return NetworkConnectivityLevelHint.Unknown;
        }

        return nativeConnectivityLevel switch
        {
            0 => NetworkConnectivityLevelHint.Unknown,
            1 => NetworkConnectivityLevelHint.None,
            2 => NetworkConnectivityLevelHint.LocalAccess,
            3 => NetworkConnectivityLevelHint.InternetAccess,
            4 => NetworkConnectivityLevelHint.ConstrainedInternetAccess,
            5 => NetworkConnectivityLevelHint.Hidden,
            _ => NetworkConnectivityLevelHint.Unknown,
        };
    }

    [LibraryImport("iphlpapi.dll")]
    private static partial uint GetNetworkConnectivityHintForInterface(
        uint interfaceIndex,
        out NlNetworkConnectivityHint connectivityHint);

    [StructLayout(LayoutKind.Sequential)]
    private struct NlNetworkConnectivityHint
    {
        public int ConnectivityLevel;
        public int ConnectivityCost;
        public byte ApproachingDataLimit;
        public byte OverDataLimit;
        public byte Roaming;
    }
}
