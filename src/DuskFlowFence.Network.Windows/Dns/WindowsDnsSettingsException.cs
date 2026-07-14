using System.ComponentModel;

namespace DuskFlowFence.Network.Windows.Dns;

public sealed class WindowsDnsSettingsException : Exception
{
    internal WindowsDnsSettingsException(
        string operation,
        Guid interfaceGuid,
        uint nativeErrorCode)
        : base(BuildMessage(operation, interfaceGuid, nativeErrorCode))
    {
        Operation = operation;
        InterfaceGuid = interfaceGuid;
        NativeErrorCode = nativeErrorCode;
    }

    public string Operation { get; }

    public Guid InterfaceGuid { get; }

    public uint NativeErrorCode { get; }

    public bool IsAccessDenied => NativeErrorCode == 5;

    private static string BuildMessage(
        string operation,
        Guid interfaceGuid,
        uint nativeErrorCode)
    {
        var systemMessage = new Win32Exception(
            unchecked((int)nativeErrorCode)).Message;
        return $"{operation} failed for interface {interfaceGuid:D} with "
            + $"0x{nativeErrorCode:X8}: {systemMessage}";
    }
}
