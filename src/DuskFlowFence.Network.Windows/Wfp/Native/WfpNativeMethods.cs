using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace DuskFlowFence.Network.Windows.Wfp.Native;

internal static class WfpNativeConstants
{
    internal const uint RpcAuthenticationWinNt = 10;
    internal const uint SessionFlagDynamic = 0x00000001;
    internal const uint ActionBlock = 0x00001001;
    internal const uint ActionPermit = 0x00001002;
    internal const uint ErrorAccessDenied = 5;
    internal const uint HResultAccessDenied = 0x80070005;
    internal const uint FwpErrorFilterNotFound = 0x80320003;
    internal const uint FwpErrorProviderNotFound = 0x80320005;
    internal const uint FwpErrorSubLayerNotFound = 0x80320007;
    internal const uint FwpErrorAlreadyExists = 0x80320009;
}

internal enum FwpDataType : uint
{
    Empty = 0,
    UInt8 = 1,
    UInt16 = 2,
    UInt32 = 3,
    UInt64 = 4,
    ByteBlob = 12,
    V4AddressMask = 256,
    V6AddressMask = 257,
}

internal enum FwpMatchType : uint
{
    Equal = 0,
}

[StructLayout(LayoutKind.Sequential)]
internal struct FwpmDisplayData0
{
    internal IntPtr Name;
    internal IntPtr Description;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FwpByteBlob
{
    internal uint Size;
    internal IntPtr Data;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FwpmSession0
{
    internal Guid SessionKey;
    internal FwpmDisplayData0 DisplayData;
    internal uint Flags;
    internal uint TransactionWaitTimeoutMilliseconds;
    internal uint ProcessId;
    internal IntPtr Sid;
    internal IntPtr UserName;
    internal int KernelMode;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FwpmProvider0
{
    internal Guid ProviderKey;
    internal FwpmDisplayData0 DisplayData;
    internal uint Flags;
    internal FwpByteBlob ProviderData;
    internal IntPtr ServiceName;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FwpmSubLayer0
{
    internal Guid SubLayerKey;
    internal FwpmDisplayData0 DisplayData;
    internal uint Flags;
    internal IntPtr ProviderKey;
    internal FwpByteBlob ProviderData;
    internal ushort Weight;
}

[StructLayout(LayoutKind.Explicit, Size = 16)]
internal struct FwpValue0
{
    [FieldOffset(0)]
    internal FwpDataType Type;

    [FieldOffset(8)]
    internal IntPtr PointerValue;

    [FieldOffset(8)]
    internal byte UInt8Value;

    [FieldOffset(8)]
    internal ushort UInt16Value;
}

[StructLayout(LayoutKind.Explicit, Size = 16)]
internal struct FwpConditionValue0
{
    [FieldOffset(0)]
    internal FwpDataType Type;

    [FieldOffset(8)]
    internal IntPtr PointerValue;

    [FieldOffset(8)]
    internal byte UInt8Value;

    [FieldOffset(8)]
    internal ushort UInt16Value;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FwpmFilterCondition0
{
    internal Guid FieldKey;
    internal FwpMatchType MatchType;
    internal FwpConditionValue0 ConditionValue;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FwpmAction0
{
    internal uint Type;
    internal Guid FilterType;
}

[StructLayout(LayoutKind.Explicit, Size = 16)]
internal struct FwpmFilterContext0
{
    [FieldOffset(0)]
    internal ulong RawContext;

    [FieldOffset(0)]
    internal Guid ProviderContextKey;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FwpmFilter0
{
    internal Guid FilterKey;
    internal FwpmDisplayData0 DisplayData;
    internal uint Flags;
    internal IntPtr ProviderKey;
    internal FwpByteBlob ProviderData;
    internal Guid LayerKey;
    internal Guid SubLayerKey;
    internal FwpValue0 Weight;
    internal uint NumberOfFilterConditions;
    internal IntPtr FilterCondition;
    internal FwpmAction0 Action;
    internal FwpmFilterContext0 Context;
    internal IntPtr Reserved;
    internal ulong FilterId;
    internal FwpValue0 EffectiveWeight;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FwpmFilterEnumTemplate0
{
    internal IntPtr ProviderKey;
    internal Guid LayerKey;
    internal uint EnumType;
    internal uint Flags;
    internal IntPtr ProviderContextTemplate;
    internal uint NumberOfFilterConditions;
    internal IntPtr FilterCondition;
    internal uint ActionMask;
    internal IntPtr CalloutKey;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FwpmField0
{
    internal IntPtr FieldKey;
    internal uint Type;
    internal FwpDataType DataType;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FwpmLayer0
{
    internal Guid LayerKey;
    internal FwpmDisplayData0 DisplayData;
    internal uint Flags;
    internal uint NumberOfFields;
    internal IntPtr Field;
    internal Guid DefaultSubLayerKey;
    internal ushort LayerId;
}

internal static class WfpNativeGuids
{
    internal static readonly Guid Provider = new("245f5b4e-283c-4f5a-9f4a-00a4baba5db4");
    internal static readonly Guid SubLayer = new("a8298a9a-3829-4030-b26c-698c5f8a7506");

    internal static readonly Guid AleAuthConnectV4 =
        new("c38d57d1-05a7-4c33-904f-7fbceee60e82");

    internal static readonly Guid AleAuthConnectV6 =
        new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");

    internal static readonly Guid AleApplicationId =
        new("d78e1e87-8644-4ea5-9437-d809ecefc971");

    internal static readonly Guid IpLocalInterface =
        new("4cd62a49-59c3-4969-b7f3-bda5d32890a4");

    internal static readonly Guid IpNextHopInterface =
        new("93ae8f5b-7f6f-4719-98c8-14e97429ef04");

    internal static readonly Guid IpLocalAddress =
        new("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957");

    internal static readonly Guid IpRemoteAddress =
        new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");

    internal static readonly Guid IpRemotePort =
        new("c35a604d-d22b-4e1a-91b4-68f674ee674b");

    internal static readonly Guid IpProtocol =
        new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");

    internal static IReadOnlyDictionary<string, Guid> RequiredConditions { get; } =
        new Dictionary<string, Guid>(StringComparer.Ordinal)
        {
            ["ALE_APP_ID"] = AleApplicationId,
            ["IP_LOCAL_INTERFACE"] = IpLocalInterface,
            ["IP_NEXTHOP_INTERFACE"] = IpNextHopInterface,
            ["IP_LOCAL_ADDRESS"] = IpLocalAddress,
            ["IP_REMOTE_ADDRESS"] = IpRemoteAddress,
            ["IP_REMOTE_PORT"] = IpRemotePort,
            ["IP_PROTOCOL"] = IpProtocol,
        };
}

internal static partial class WfpNativeMethods
{
    [LibraryImport(
        "fwpuclnt.dll",
        EntryPoint = "FwpmEngineOpen0",
        StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint FwpmEngineOpen0(
        string? serverName,
        uint authenticationService,
        IntPtr authenticationIdentity,
        in FwpmSession0 session,
        out IntPtr engineHandle);

    [LibraryImport("fwpuclnt.dll", EntryPoint = "FwpmEngineClose0")]
    internal static partial uint FwpmEngineClose0(IntPtr engineHandle);

    [LibraryImport("fwpuclnt.dll", EntryPoint = "FwpmTransactionBegin0")]
    internal static partial uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [LibraryImport("fwpuclnt.dll", EntryPoint = "FwpmTransactionCommit0")]
    internal static partial uint FwpmTransactionCommit0(IntPtr engineHandle);

    [LibraryImport("fwpuclnt.dll", EntryPoint = "FwpmTransactionAbort0")]
    internal static partial uint FwpmTransactionAbort0(IntPtr engineHandle);

    [LibraryImport("fwpuclnt.dll", EntryPoint = "FwpmProviderAdd0")]
    internal static partial uint FwpmProviderAdd0(
        IntPtr engineHandle,
        in FwpmProvider0 provider,
        IntPtr securityDescriptor);

    [LibraryImport("fwpuclnt.dll", EntryPoint = "FwpmProviderGetByKey0")]
    internal static partial uint FwpmProviderGetByKey0(
        IntPtr engineHandle,
        in Guid key,
        out IntPtr provider);

    [LibraryImport("fwpuclnt.dll", EntryPoint = "FwpmSubLayerAdd0")]
    internal static partial uint FwpmSubLayerAdd0(
        IntPtr engineHandle,
        in FwpmSubLayer0 subLayer,
        IntPtr securityDescriptor);

    [LibraryImport("fwpuclnt.dll", EntryPoint = "FwpmSubLayerGetByKey0")]
    internal static partial uint FwpmSubLayerGetByKey0(
        IntPtr engineHandle,
        in Guid key,
        out IntPtr subLayer);

    [LibraryImport("fwpuclnt.dll", EntryPoint = "FwpmFilterAdd0")]
    internal static partial uint FwpmFilterAdd0(
        IntPtr engineHandle,
        in FwpmFilter0 filter,
        IntPtr securityDescriptor,
        out ulong id);

    [LibraryImport("fwpuclnt.dll", EntryPoint = "FwpmFilterDeleteById0")]
    internal static partial uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);

    [LibraryImport("fwpuclnt.dll", EntryPoint = "FwpmFilterGetById0")]
    internal static partial uint FwpmFilterGetById0(
        IntPtr engineHandle,
        ulong id,
        out IntPtr filter);

    [LibraryImport("fwpuclnt.dll", EntryPoint = "FwpmFilterCreateEnumHandle0")]
    internal static partial uint FwpmFilterCreateEnumHandle0(
        IntPtr engineHandle,
        in FwpmFilterEnumTemplate0 enumTemplate,
        out IntPtr enumHandle);

    [LibraryImport("fwpuclnt.dll", EntryPoint = "FwpmFilterCreateEnumHandle0")]
    internal static partial uint FwpmFilterCreateEnumHandleAll0(
        IntPtr engineHandle,
        IntPtr enumTemplate,
        out IntPtr enumHandle);

    [LibraryImport("fwpuclnt.dll", EntryPoint = "FwpmFilterEnum0")]
    internal static partial uint FwpmFilterEnum0(
        IntPtr engineHandle,
        IntPtr enumHandle,
        uint numberOfEntriesRequested,
        out IntPtr entries,
        out uint numberOfEntriesReturned);

    [LibraryImport("fwpuclnt.dll", EntryPoint = "FwpmFilterDestroyEnumHandle0")]
    internal static partial uint FwpmFilterDestroyEnumHandle0(
        IntPtr engineHandle,
        IntPtr enumHandle);

    [LibraryImport("fwpuclnt.dll", EntryPoint = "FwpmLayerGetByKey0")]
    internal static partial uint FwpmLayerGetByKey0(
        IntPtr engineHandle,
        in Guid key,
        out IntPtr layer);

    [LibraryImport(
        "fwpuclnt.dll",
        EntryPoint = "FwpmGetAppIdFromFileName0",
        StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint FwpmGetAppIdFromFileName0(
        string fileName,
        out IntPtr applicationId);

    [LibraryImport("fwpuclnt.dll", EntryPoint = "FwpmFreeMemory0")]
    internal static partial void FwpmFreeMemory0(ref IntPtr memory);
}

internal sealed class SafeWfpEngineHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    internal SafeWfpEngineHandle(IntPtr handle)
        : base(ownsHandle: true)
    {
        SetHandle(handle);
    }

    protected override bool ReleaseHandle() =>
        WfpNativeMethods.FwpmEngineClose0(handle) == 0;
}

internal static class WfpNativeLayout
{
    internal static void Validate()
    {
        if (IntPtr.Size != 8)
        {
            throw new PlatformNotSupportedException(
                "DuskFlowFence v1 supports only the Windows x64 WFP ABI.");
        }

        ValidateSize<FwpmDisplayData0>(16);
        ValidateSize<FwpByteBlob>(16);
        ValidateSize<FwpmSession0>(72);
        ValidateSize<FwpmProvider0>(64);
        ValidateSize<FwpmSubLayer0>(72);
        ValidateSize<FwpValue0>(16);
        ValidateSize<FwpConditionValue0>(16);
        ValidateSize<FwpmFilterCondition0>(40);
        ValidateSize<FwpmAction0>(20);
        ValidateSize<FwpmFilter0>(200);
        ValidateSize<FwpmFilterEnumTemplate0>(72);
        ValidateSize<FwpmField0>(16);
        ValidateSize<FwpmLayer0>(72);

        ValidateOffset<FwpmSession0>(nameof(FwpmSession0.Flags), 32);
        ValidateOffset<FwpmSession0>(nameof(FwpmSession0.Sid), 48);
        ValidateOffset<FwpmSession0>(nameof(FwpmSession0.KernelMode), 64);
        ValidateOffset<FwpmProvider0>(nameof(FwpmProvider0.ProviderData), 40);
        ValidateOffset<FwpmProvider0>(nameof(FwpmProvider0.ServiceName), 56);
        ValidateOffset<FwpmSubLayer0>(nameof(FwpmSubLayer0.ProviderKey), 40);
        ValidateOffset<FwpmSubLayer0>(nameof(FwpmSubLayer0.Weight), 64);
        ValidateOffset<FwpValue0>(nameof(FwpValue0.PointerValue), 8);
        ValidateOffset<FwpmFilterCondition0>(nameof(FwpmFilterCondition0.ConditionValue), 24);
        ValidateOffset<FwpmFilter0>(nameof(FwpmFilter0.ProviderKey), 40);
        ValidateOffset<FwpmFilter0>(nameof(FwpmFilter0.Weight), 96);
        ValidateOffset<FwpmFilter0>(nameof(FwpmFilter0.FilterCondition), 120);
        ValidateOffset<FwpmFilter0>(nameof(FwpmFilter0.Action), 128);
        ValidateOffset<FwpmFilter0>(nameof(FwpmFilter0.Context), 152);
        ValidateOffset<FwpmFilter0>(nameof(FwpmFilter0.FilterId), 176);
        ValidateOffset<FwpmFilterEnumTemplate0>(
            nameof(FwpmFilterEnumTemplate0.ProviderContextTemplate),
            32);
        ValidateOffset<FwpmFilterEnumTemplate0>(
            nameof(FwpmFilterEnumTemplate0.FilterCondition),
            48);
        ValidateOffset<FwpmFilterEnumTemplate0>(
            nameof(FwpmFilterEnumTemplate0.CalloutKey),
            64);
        ValidateOffset<FwpmLayer0>(nameof(FwpmLayer0.Field), 40);
        ValidateOffset<FwpmLayer0>(nameof(FwpmLayer0.DefaultSubLayerKey), 48);
    }

    private static void ValidateSize<T>(int expected)
        where T : struct
    {
        var actual = Marshal.SizeOf<T>();
        if (actual != expected)
        {
            throw new PlatformNotSupportedException(
                $"Unexpected {typeof(T).Name} ABI size: expected {expected}, got {actual}.");
        }
    }

    private static void ValidateOffset<T>(string fieldName, int expected)
        where T : struct
    {
        var actual = Marshal.OffsetOf<T>(fieldName).ToInt32();
        if (actual != expected)
        {
            throw new PlatformNotSupportedException(
                $"Unexpected {typeof(T).Name}.{fieldName} ABI offset: " +
                $"expected {expected}, got {actual}.");
        }
    }
}
