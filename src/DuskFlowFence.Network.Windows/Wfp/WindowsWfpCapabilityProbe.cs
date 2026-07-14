using System.Runtime.InteropServices;
using DuskFlowFence.Network.Abstractions.Wfp;
using DuskFlowFence.Network.Windows.Wfp.Native;

namespace DuskFlowFence.Network.Windows.Wfp;

public enum WfpMutationCapability
{
    NotTested = 0,
    Available = 1,
    AccessDenied = 2,
    Failed = 3,
}

public sealed record WfpCapabilityDiagnostic(
    string Code,
    string Message,
    uint? NativeErrorCode = null);

public sealed record WfpLayerCapability(
    WfpAddressFamily AddressFamily,
    bool LayerPresent,
    IReadOnlyList<string> MissingConditions,
    uint? NativeErrorCode = null);

public sealed class WfpCapabilityReport
{
    internal WfpCapabilityReport(
        bool isWindows,
        bool engineOpened,
        bool dynamicSessionOpened,
        bool applicationIdResolutionSucceeded,
        IEnumerable<WfpLayerCapability> layers,
        WfpMutationCapability mutationCapability,
        IEnumerable<WfpCapabilityDiagnostic> diagnostics)
    {
        IsWindows = isWindows;
        EngineOpened = engineOpened;
        DynamicSessionOpened = dynamicSessionOpened;
        ApplicationIdResolutionSucceeded = applicationIdResolutionSucceeded;
        Layers = layers.ToArray();
        MutationCapability = mutationCapability;
        Diagnostics = diagnostics.ToArray();
    }

    public bool IsWindows { get; }

    public bool EngineOpened { get; }

    public bool DynamicSessionOpened { get; }

    public bool ApplicationIdResolutionSucceeded { get; }

    public IReadOnlyList<WfpLayerCapability> Layers { get; }

    public WfpMutationCapability MutationCapability { get; }

    public IReadOnlyList<WfpCapabilityDiagnostic> Diagnostics { get; }

    public bool RequiredReadOnlyCapabilitiesPresent =>
        IsWindows &&
        EngineOpened &&
        DynamicSessionOpened &&
        ApplicationIdResolutionSucceeded &&
        Layers.Count == 2 &&
        Layers.All(static layer =>
            layer.LayerPresent && layer.MissingConditions.Count == 0);
}

public static class WindowsWfpCapabilityProbe
{
    public static WfpCapabilityReport ProbeReadOnly()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new WfpCapabilityReport(
                isWindows: false,
                engineOpened: false,
                dynamicSessionOpened: false,
                applicationIdResolutionSucceeded: false,
                layers: [],
                WfpMutationCapability.NotTested,
                diagnostics:
                [
                    new WfpCapabilityDiagnostic(
                        "WFP_PLATFORM_UNSUPPORTED",
                        "Windows Filtering Platform is available only on Windows."),
                ]);
        }

        try
        {
            using var engine = WfpEngineFactory.Open(
                "DuskFlowFence read-only capability probe",
                dynamicSession: true);
            var layers = WfpLayerInspector.InspectRequiredLayers(engine);
            var diagnostics = BuildLayerDiagnostics(layers);
            var applicationIdResolutionSucceeded = TryResolveCurrentApplicationId(diagnostics);
            diagnostics.Add(new WfpCapabilityDiagnostic(
                "WFP_MUTATION_NOT_TESTED",
                "The read-only probe opened no transaction and created no provider, sublayer, or filter."));

            return new WfpCapabilityReport(
                isWindows: true,
                engineOpened: true,
                dynamicSessionOpened: true,
                applicationIdResolutionSucceeded,
                layers,
                WfpMutationCapability.NotTested,
                diagnostics);
        }
        catch (WfpNativeException exception)
        {
            return new WfpCapabilityReport(
                isWindows: true,
                engineOpened: false,
                dynamicSessionOpened: false,
                applicationIdResolutionSucceeded: false,
                layers: [],
                exception.IsAccessDenied
                    ? WfpMutationCapability.AccessDenied
                    : WfpMutationCapability.Failed,
                diagnostics:
                [
                    new WfpCapabilityDiagnostic(
                        "WFP_ENGINE_OPEN_FAILED",
                        exception.Message,
                        exception.NativeErrorCode),
                ]);
        }
        catch (Exception exception) when (
            exception is PlatformNotSupportedException or
            TypeLoadException or
            DllNotFoundException or
            EntryPointNotFoundException)
        {
            return new WfpCapabilityReport(
                isWindows: true,
                engineOpened: false,
                dynamicSessionOpened: false,
                applicationIdResolutionSucceeded: false,
                layers: [],
                WfpMutationCapability.Failed,
                diagnostics:
                [
                    new WfpCapabilityDiagnostic(
                        "WFP_ABI_UNAVAILABLE",
                        exception.Message),
                ]);
        }
    }

    private static bool TryResolveCurrentApplicationId(
        List<WfpCapabilityDiagnostic> diagnostics)
    {
        var processPath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(processPath))
        {
            diagnostics.Add(new WfpCapabilityDiagnostic(
                "WFP_APP_ID_PATH_UNAVAILABLE",
                "The current executable path was unavailable for ALE_APP_ID validation."));
            return false;
        }

        try
        {
            var application = new WfpApplicationPath(processPath);
            var applicationId = new WfpApplicationIdResolver().Resolve(application);
            if (applicationId.Length == 0)
            {
                diagnostics.Add(new WfpCapabilityDiagnostic(
                    "WFP_APP_ID_EMPTY",
                    "FwpmGetAppIdFromFileName0 returned an empty ALE_APP_ID."));
                return false;
            }

            return true;
        }
        catch (WfpNativeException exception)
        {
            diagnostics.Add(new WfpCapabilityDiagnostic(
                "WFP_APP_ID_RESOLUTION_FAILED",
                exception.Message,
                exception.NativeErrorCode));
            return false;
        }
        catch (ArgumentException exception)
        {
            diagnostics.Add(new WfpCapabilityDiagnostic(
                "WFP_APP_ID_PATH_INVALID",
                exception.Message));
            return false;
        }
    }

    private static List<WfpCapabilityDiagnostic> BuildLayerDiagnostics(
        IEnumerable<WfpLayerCapability> layers)
    {
        var diagnostics = new List<WfpCapabilityDiagnostic>();
        foreach (var layer in layers)
        {
            if (!layer.LayerPresent)
            {
                var accessDenied = layer.NativeErrorCode is
                    WfpNativeConstants.ErrorAccessDenied or
                    WfpNativeConstants.HResultAccessDenied;
                diagnostics.Add(new WfpCapabilityDiagnostic(
                    accessDenied
                        ? "WFP_LAYER_READ_ACCESS_DENIED"
                        : "WFP_REQUIRED_LAYER_MISSING",
                    $"ALE_AUTH_CONNECT_{layer.AddressFamily} " +
                    (accessDenied ? "could not be inspected" : "is not available") +
                    (layer.NativeErrorCode is { } errorCode
                        ? $" (FwpmLayerGetByKey0: 0x{errorCode:X8})."
                        : "."),
                    layer.NativeErrorCode));
            }
            else if (layer.MissingConditions.Count != 0)
            {
                diagnostics.Add(new WfpCapabilityDiagnostic(
                    "WFP_REQUIRED_CONDITION_MISSING",
                    $"ALE_AUTH_CONNECT_{layer.AddressFamily} is missing: " +
                    string.Join(", ", layer.MissingConditions)));
            }
        }

        return diagnostics;
    }
}

internal static class WfpLayerInspector
{
    internal static IReadOnlyList<WfpLayerCapability> InspectRequiredLayers(
        SafeWfpEngineHandle engine) =>
    [
        InspectLayer(engine, WfpAddressFamily.IPv4, WfpNativeGuids.AleAuthConnectV4),
        InspectLayer(engine, WfpAddressFamily.IPv6, WfpNativeGuids.AleAuthConnectV6),
    ];

    private static WfpLayerCapability InspectLayer(
        SafeWfpEngineHandle engine,
        WfpAddressFamily addressFamily,
        Guid layerKey)
    {
        var error = WfpNativeMethods.FwpmLayerGetByKey0(
            engine.DangerousGetHandle(),
            in layerKey,
            out var nativeLayer);
        if (error != 0)
        {
            return new WfpLayerCapability(
                addressFamily,
                LayerPresent: false,
                MissingConditions: WfpNativeGuids.RequiredConditions.Keys.ToArray(),
                NativeErrorCode: error);
        }

        if (nativeLayer == IntPtr.Zero)
        {
            return new WfpLayerCapability(
                addressFamily,
                LayerPresent: false,
                MissingConditions: WfpNativeGuids.RequiredConditions.Keys.ToArray());
        }

        try
        {
            var layer = Marshal.PtrToStructure<FwpmLayer0>(nativeLayer);
            var availableFields = ReadFields(layer);
            var missingFields = WfpNativeGuids.RequiredConditions
                .Where(required => !availableFields.Contains(required.Value))
                .Select(static required => required.Key)
                .ToArray();
            return new WfpLayerCapability(
                addressFamily,
                LayerPresent: true,
                MissingConditions: missingFields);
        }
        finally
        {
            WfpNativeMethods.FwpmFreeMemory0(ref nativeLayer);
        }
    }

    private static HashSet<Guid> ReadFields(FwpmLayer0 layer)
    {
        var result = new HashSet<Guid>();
        if (layer.NumberOfFields == 0 || layer.Field == IntPtr.Zero)
        {
            return result;
        }

        var fieldSize = Marshal.SizeOf<FwpmField0>();
        for (var index = 0U; index < layer.NumberOfFields; index++)
        {
            var offset = checked((int)index * fieldSize);
            var fieldPointer = IntPtr.Add(layer.Field, offset);
            var field = Marshal.PtrToStructure<FwpmField0>(fieldPointer);
            if (field.FieldKey != IntPtr.Zero)
            {
                result.Add(Marshal.PtrToStructure<Guid>(field.FieldKey));
            }
        }

        return result;
    }
}
