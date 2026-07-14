using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace DuskFlowFence.Network.Windows;

[SupportedOSPlatform("windows")]
internal interface IWindowsSsidReader
{
    IReadOnlyDictionary<Guid, string> ReadConnectedSsids();
}

[SupportedOSPlatform("windows")]
internal sealed partial class WindowsSsidReader : IWindowsSsidReader
{
    private const uint ClientVersion = 2;
    private const int InterfaceStateConnected = 1;
    private const int CurrentConnectionOpcode = 7;

    public IReadOnlyDictionary<Guid, string> ReadConnectedSsids()
    {
        if (WlanOpenHandle(
                ClientVersion,
                IntPtr.Zero,
                out _,
                out var clientHandle) != 0)
        {
            return new Dictionary<Guid, string>();
        }

        try
        {
            return ReadConnectedSsids(clientHandle);
        }
        finally
        {
            _ = WlanCloseHandle(clientHandle, IntPtr.Zero);
        }
    }

    private static Dictionary<Guid, string> ReadConnectedSsids(
        IntPtr clientHandle)
    {
        if (WlanEnumInterfaces(clientHandle, IntPtr.Zero, out var listPointer) != 0)
        {
            return new Dictionary<Guid, string>();
        }

        try
        {
            var result = new Dictionary<Guid, string>();
            var count = Marshal.ReadInt32(listPointer);
            var itemOffset = sizeof(uint) * 2;
            var itemSize = Marshal.SizeOf<WlanInterfaceInfo>();

            for (var index = 0; index < count; index++)
            {
                var itemPointer = IntPtr.Add(
                    listPointer,
                    itemOffset + (index * itemSize));
                var item = Marshal.PtrToStructure<WlanInterfaceInfo>(itemPointer);
                if (item.State != InterfaceStateConnected)
                {
                    continue;
                }

                var ssid = ReadSsid(clientHandle, item.InterfaceGuid);
                if (!string.IsNullOrEmpty(ssid))
                {
                    result[item.InterfaceGuid] = ssid;
                }
            }

            return result;
        }
        finally
        {
            WlanFreeMemory(listPointer);
        }
    }

    private static string? ReadSsid(IntPtr clientHandle, Guid interfaceGuid)
    {
        var result = WlanQueryInterface(
            clientHandle,
            in interfaceGuid,
            CurrentConnectionOpcode,
            IntPtr.Zero,
            out _,
            out var dataPointer,
            out _);
        if (result != 0 || dataPointer == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            var attributes = Marshal.PtrToStructure<WlanConnectionAttributes>(
                dataPointer);
            var length = Math.Min(
                checked((int)attributes.Association.Ssid.Length),
                attributes.Association.Ssid.Value.Length);
            return length == 0
                ? null
                : Encoding.UTF8.GetString(
                    attributes.Association.Ssid.Value,
                    0,
                    length);
        }
        finally
        {
            WlanFreeMemory(dataPointer);
        }
    }

    [LibraryImport("wlanapi.dll")]
    private static partial uint WlanOpenHandle(
        uint clientVersion,
        IntPtr reserved,
        out uint negotiatedVersion,
        out IntPtr clientHandle);

    [LibraryImport("wlanapi.dll")]
    private static partial uint WlanCloseHandle(
        IntPtr clientHandle,
        IntPtr reserved);

    [LibraryImport("wlanapi.dll")]
    private static partial uint WlanEnumInterfaces(
        IntPtr clientHandle,
        IntPtr reserved,
        out IntPtr interfaceList);

    [LibraryImport("wlanapi.dll")]
    private static partial uint WlanQueryInterface(
        IntPtr clientHandle,
        in Guid interfaceGuid,
        int opcode,
        IntPtr reserved,
        out uint dataSize,
        out IntPtr data,
        out int opcodeValueType);

    [LibraryImport("wlanapi.dll")]
    private static partial void WlanFreeMemory(IntPtr memory);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WlanInterfaceInfo
    {
        public Guid InterfaceGuid;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string Description;

        public int State;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WlanConnectionAttributes
    {
        public int InterfaceState;
        public int ConnectionMode;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string ProfileName;

        public WlanAssociationAttributes Association;
        public WlanSecurityAttributes Security;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Dot11Ssid
    {
        public uint Length;

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
        public byte[] Value;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WlanAssociationAttributes
    {
        public Dot11Ssid Ssid;
        public int BssType;

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]
        public byte[] Bssid;

        public int PhyType;
        public uint PhyIndex;
        public uint SignalQuality;
        public uint ReceiveRate;
        public uint TransmitRate;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WlanSecurityAttributes
    {
        public int SecurityEnabled;
        public int OneXEnabled;
        public int AuthenticationAlgorithm;
        public int CipherAlgorithm;
    }
}
