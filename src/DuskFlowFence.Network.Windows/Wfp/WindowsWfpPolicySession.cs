using System.Security.Cryptography;
using System.Text;
using DuskFlowFence.Network.Abstractions.Wfp;
using DuskFlowFence.Network.Windows.Wfp.Native;

namespace DuskFlowFence.Network.Windows.Wfp;

public sealed class WindowsWfpPolicySession : IWfpPolicySession
{
    private const ushort SubLayerWeight = 0x6F00;

    private readonly object _syncRoot = new();
    private readonly SafeWfpEngineHandle _engine;
    private readonly WfpApplicationIdResolver _applicationIdResolver = new();
    private IReadOnlyList<ulong> _activeFilterIds = [];
    private long? _activeGeneration;
    private string? _activeSignature;
    private bool _disposed;

    private WindowsWfpPolicySession(SafeWfpEngineHandle engine)
    {
        _engine = engine;
    }

    public static Guid ProviderKey => WfpNativeGuids.Provider;

    public static Guid SubLayerKey => WfpNativeGuids.SubLayer;

    public long? ActiveGeneration
    {
        get
        {
            lock (_syncRoot)
            {
                return _activeGeneration;
            }
        }
    }

    public IReadOnlyList<ulong> ActiveFilterIds
    {
        get
        {
            lock (_syncRoot)
            {
                return _activeFilterIds.ToArray();
            }
        }
    }

    public static WindowsWfpPolicySession Open()
    {
        var engine = WfpEngineFactory.Open(
            "DuskFlowFence protection service",
            dynamicSession: true);
        try
        {
            var layerCapabilities = WfpLayerInspector.InspectRequiredLayers(engine);
            var unsupportedLayers = layerCapabilities.Where(static layer =>
                !layer.LayerPresent || layer.MissingConditions.Count != 0).ToArray();
            if (unsupportedLayers.Length != 0)
            {
                var accessDenied = unsupportedLayers.FirstOrDefault(static layer =>
                    layer.NativeErrorCode is
                        WfpNativeConstants.ErrorAccessDenied or
                        WfpNativeConstants.HResultAccessDenied);
                if (accessDenied is not null)
                {
                    throw new WfpNativeException(
                        $"FwpmLayerGetByKey0(ALE_AUTH_CONNECT_{accessDenied.AddressFamily})",
                        accessDenied.NativeErrorCode!.Value);
                }

                var details = string.Join(
                    "; ",
                    unsupportedLayers.Select(static layer =>
                        $"{layer.AddressFamily}: " +
                        (layer.LayerPresent
                            ? string.Join(", ", layer.MissingConditions)
                            : "layer missing")));
                throw new PlatformNotSupportedException(
                    "Required ALE_AUTH_CONNECT capabilities are unavailable: " + details);
            }

            AddOwnedProviderAndSubLayer(engine);
            return new WindowsWfpPolicySession(engine);
        }
        catch
        {
            engine.Dispose();
            throw;
        }
    }

    public void ReplaceRuleSet(
        WfpCompiledRuleSet ruleSet,
        WfpTransactionCommitGuard? commitGuard = null)
    {
        ArgumentNullException.ThrowIfNull(ruleSet);
        EnsureTransactionCommitAllowed(commitGuard);
        lock (_syncRoot)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var signature = CreateSignature(ruleSet);
            if (!ShouldReplaceRuleSet(
                    _activeGeneration,
                    _activeSignature,
                    ruleSet.Generation,
                    signature))
            {
                return;
            }

            ReplaceRuleSetInTransaction(ruleSet, signature, commitGuard);
        }
    }

    internal static bool ShouldReplaceRuleSet(
        long? activeGeneration,
        string? activeSignature,
        long candidateGeneration,
        string candidateSignature)
    {
        if (activeGeneration is not { } currentGeneration)
        {
            return true;
        }

        if (candidateGeneration < currentGeneration)
        {
            throw new InvalidOperationException(
                $"Stale WFP generation {candidateGeneration} cannot replace active generation " +
                $"{currentGeneration}.");
        }

        return candidateGeneration != currentGeneration
            || !string.Equals(candidateSignature, activeSignature, StringComparison.Ordinal);
    }

    internal static void EnsureTransactionCommitAllowed(
        WfpTransactionCommitGuard? commitGuard)
    {
        commitGuard?.ThrowIfCommitRejected();
    }

    public void Dispose()
    {
        lock (_syncRoot)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _engine.Dispose();
            _activeFilterIds = [];
            _activeSignature = null;
            _activeGeneration = null;
        }
    }

    private static void AddOwnedProviderAndSubLayer(SafeWfpEngineHandle engine)
    {
        var handle = engine.DangerousGetHandle();
        WfpNativeError.ThrowIfFailed(
            WfpNativeMethods.FwpmTransactionBegin0(handle, flags: 0),
            "FwpmTransactionBegin0(provider initialization)");
        var transactionOpen = true;

        try
        {
            using var arena = new UnmanagedArena();
            var provider = new FwpmProvider0
            {
                ProviderKey = WfpNativeGuids.Provider,
                DisplayData = new FwpmDisplayData0
                {
                    Name = arena.AllocateString("DuskFlowFence dynamic provider"),
                    Description = arena.AllocateString(
                        "Owns only DuskFlowFence dynamic WFP objects."),
                },
            };
            WfpNativeError.ThrowIfFailed(
                WfpNativeMethods.FwpmProviderAdd0(
                    handle,
                    in provider,
                    securityDescriptor: IntPtr.Zero),
                "FwpmProviderAdd0(DuskFlowFence)");

            var providerKey = WfpNativeGuids.Provider;
            var subLayer = new FwpmSubLayer0
            {
                SubLayerKey = WfpNativeGuids.SubLayer,
                DisplayData = new FwpmDisplayData0
                {
                    Name = arena.AllocateString("DuskFlowFence guards"),
                    Description = arena.AllocateString(
                        "Fixed-weight DuskFlowFence ALE_AUTH_CONNECT guards."),
                },
                ProviderKey = arena.AllocateStruct(in providerKey),
                Weight = SubLayerWeight,
            };
            WfpNativeError.ThrowIfFailed(
                WfpNativeMethods.FwpmSubLayerAdd0(
                    handle,
                    in subLayer,
                    securityDescriptor: IntPtr.Zero),
                "FwpmSubLayerAdd0(DuskFlowFence)");

            WfpNativeError.ThrowIfFailed(
                WfpNativeMethods.FwpmTransactionCommit0(handle),
                "FwpmTransactionCommit0(provider initialization)");
            transactionOpen = false;
        }
        catch (Exception exception)
        {
            AbortOrThrow(handle, ref transactionOpen, exception);
            throw;
        }
    }

    private void ReplaceRuleSetInTransaction(
        WfpCompiledRuleSet ruleSet,
        string signature,
        WfpTransactionCommitGuard? commitGuard)
    {
        var handle = _engine.DangerousGetHandle();
        WfpNativeError.ThrowIfFailed(
            WfpNativeMethods.FwpmTransactionBegin0(handle, flags: 0),
            "FwpmTransactionBegin0(rule replacement)");
        var transactionOpen = true;

        try
        {
            foreach (var filterId in _activeFilterIds)
            {
                WfpNativeError.ThrowIfFailed(
                    WfpNativeMethods.FwpmFilterDeleteById0(handle, filterId),
                    $"FwpmFilterDeleteById0({filterId})");
            }

            var replacementFilterIds = new List<ulong>(ruleSet.Rules.Count);
            foreach (var rule in ruleSet.Rules)
            {
                using var arena = new UnmanagedArena();
                var nativeFilter = WfpFilterMarshaller.Build(
                    rule,
                    _applicationIdResolver,
                    arena);
                WfpNativeError.ThrowIfFailed(
                    WfpNativeMethods.FwpmFilterAdd0(
                        handle,
                        in nativeFilter,
                        securityDescriptor: IntPtr.Zero,
                        out var filterId),
                    $"FwpmFilterAdd0({rule.Group}/{rule.AddressFamily})");

                if (filterId == 0)
                {
                    throw new InvalidOperationException(
                        "FwpmFilterAdd0 succeeded without returning a filter identifier.");
                }

                replacementFilterIds.Add(filterId);
            }

            // The topology epoch can change while native filters are being
            // marshalled and added.  Reject immediately before the atomic commit
            // so the catch path aborts instead of exposing a stale relaxation.
            EnsureTransactionCommitAllowed(commitGuard);
            WfpNativeError.ThrowIfFailed(
                WfpNativeMethods.FwpmTransactionCommit0(handle),
                "FwpmTransactionCommit0(rule replacement)");
            transactionOpen = false;

            _activeFilterIds = replacementFilterIds;
            _activeSignature = signature;
            _activeGeneration = ruleSet.Generation;
        }
        catch (Exception exception)
        {
            AbortOrThrow(handle, ref transactionOpen, exception);
            throw;
        }
    }

    private static void AbortOrThrow(
        IntPtr engineHandle,
        ref bool transactionOpen,
        Exception transactionFailure)
    {
        if (!transactionOpen)
        {
            return;
        }

        var abortError = WfpNativeMethods.FwpmTransactionAbort0(engineHandle);
        transactionOpen = false;
        if (abortError != 0)
        {
            throw new WfpTransactionException(transactionFailure, abortError);
        }
    }

    private static string CreateSignature(WfpCompiledRuleSet ruleSet)
    {
        var builder = new StringBuilder();
        foreach (var rule in ruleSet.Rules)
        {
            builder.Append((int)rule.Group).Append('|')
                .Append((int)rule.AddressFamily).Append('|')
                .Append((int)rule.Action).Append('|')
                .Append(rule.Weight).Append('|');

            foreach (var condition in rule.Conditions)
            {
                switch (condition)
                {
                    case WfpApplicationCondition application:
                        builder.Append("app:")
                            .Append(application.Application.Value.ToUpperInvariant());
                        break;
                    case WfpInterfaceCondition interfaceCondition:
                        builder.Append("if:").Append(interfaceCondition.InterfaceLuid.Value);
                        break;
                    case WfpNextHopInterfaceCondition nextHopInterface:
                        builder.Append("next-if:")
                            .Append(nextHopInterface.InterfaceLuid.Value);
                        break;
                    case WfpLocalAddressCondition localAddress:
                        builder.Append("local:").Append(localAddress.Prefix);
                        break;
                    case WfpRemoteAddressCondition remoteAddress:
                        builder.Append("addr:").Append(remoteAddress.Prefix);
                        break;
                    case WfpRemotePortCondition remotePort:
                        builder.Append("port:").Append(remotePort.Port);
                        break;
                    case WfpProtocolCondition protocol:
                        builder.Append("proto:").Append((byte)protocol.Protocol);
                        break;
                    default:
                        throw new ArgumentException(
                            $"Unknown WFP condition type '{condition.GetType().FullName}'.",
                            nameof(ruleSet));
                }

                builder.Append(';');
            }

            builder.AppendLine();
        }

        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(builder.ToString())));
    }
}

public static class WindowsWfpFilterInspector
{
    public sealed record OwnedObjectInspection(
        bool ProviderPresent,
        bool SubLayerPresent,
        IReadOnlyList<ulong> FilterIds)
    {
        public bool IsClean => !ProviderPresent
            && !SubLayerPresent
            && FilterIds.Count == 0;
    }

    public static bool Exists(ulong filterId)
    {
        ArgumentOutOfRangeException.ThrowIfZero(filterId);

        using var engine = WfpEngineFactory.Open(
            "DuskFlowFence filter cleanup inspector",
            dynamicSession: false);
        var error = WfpNativeMethods.FwpmFilterGetById0(
            engine.DangerousGetHandle(),
            filterId,
            out var filter);

        if (error == WfpNativeConstants.FwpErrorFilterNotFound)
        {
            return false;
        }

        WfpNativeError.ThrowIfFailed(error, $"FwpmFilterGetById0({filterId})");
        if (filter == IntPtr.Zero)
        {
            throw new InvalidOperationException(
                "FwpmFilterGetById0 succeeded but returned a null filter pointer.");
        }

        WfpNativeMethods.FwpmFreeMemory0(ref filter);
        return true;
    }

    /// <summary>
    /// Enumerates every WFP object owned by DuskFlowFence's fixed provider.
    /// This is intentionally independent of a recovery journal so maintenance
    /// can prove that no unrecorded dynamic filter survived.
    /// </summary>
    public static OwnedObjectInspection InspectOwnedObjects()
    {
        using var engine = WfpEngineFactory.Open(
            "DuskFlowFence owned-object inspector",
            dynamicSession: false);
        var handle = engine.DangerousGetHandle();
        var providerPresent = ObjectExists(
            handle,
            WindowsWfpPolicySession.ProviderKey,
            WfpNativeMethods.FwpmProviderGetByKey0,
            WfpNativeConstants.FwpErrorProviderNotFound,
            "FwpmProviderGetByKey0(DuskFlowFence)");
        var subLayerPresent = ObjectExists(
            handle,
            WindowsWfpPolicySession.SubLayerKey,
            WfpNativeMethods.FwpmSubLayerGetByKey0,
            WfpNativeConstants.FwpErrorSubLayerNotFound,
            "FwpmSubLayerGetByKey0(DuskFlowFence)");
        if (!providerPresent)
        {
            // WFP does not permit a filter to outlive the provider it references.
            // Avoid creating a provider-scoped enum template that BFE correctly
            // rejects as incapable of matching any object.
            return new OwnedObjectInspection(
                ProviderPresent: false,
                subLayerPresent,
                FilterIds: []);
        }

        WfpNativeError.ThrowIfFailed(
            WfpNativeMethods.FwpmFilterCreateEnumHandleAll0(
                handle,
                IntPtr.Zero,
                out var enumHandle),
            "FwpmFilterCreateEnumHandle0(DuskFlowFence)");
        if (enumHandle == IntPtr.Zero)
        {
            throw new InvalidOperationException(
                "FwpmFilterCreateEnumHandle0 returned a null handle.");
        }

        try
        {
            var filterIds = EnumerateFilterIds(handle, enumHandle);
            return new OwnedObjectInspection(
                providerPresent,
                subLayerPresent,
                filterIds);
        }
        finally
        {
            WfpNativeError.ThrowIfFailed(
                WfpNativeMethods.FwpmFilterDestroyEnumHandle0(
                    handle,
                    enumHandle),
                "FwpmFilterDestroyEnumHandle0(DuskFlowFence)");
        }
    }

    private static List<ulong> EnumerateFilterIds(
        IntPtr engineHandle,
        IntPtr enumHandle)
    {
        const uint pageSize = 256;
        var filterIds = new List<ulong>();
        while (true)
        {
            WfpNativeError.ThrowIfFailed(
                WfpNativeMethods.FwpmFilterEnum0(
                    engineHandle,
                    enumHandle,
                    pageSize,
                    out var entries,
                    out var returned),
                "FwpmFilterEnum0(DuskFlowFence)");
            try
            {
                if (returned == 0)
                {
                    return filterIds;
                }

                if (entries == IntPtr.Zero || returned > pageSize)
                {
                    throw new InvalidOperationException(
                        "FwpmFilterEnum0 returned an inconsistent result.");
                }

                for (var index = 0U; index < returned; index++)
                {
                    var filterPointer = System.Runtime.InteropServices.Marshal.ReadIntPtr(
                        entries,
                        checked((int)index * IntPtr.Size));
                    if (filterPointer == IntPtr.Zero)
                    {
                        throw new InvalidOperationException(
                            "FwpmFilterEnum0 returned a null filter entry.");
                    }

                    var filter = System.Runtime.InteropServices.Marshal
                        .PtrToStructure<FwpmFilter0>(filterPointer);
                    if (filter.ProviderKey == IntPtr.Zero)
                    {
                        continue;
                    }

                    var providerKey = System.Runtime.InteropServices.Marshal
                        .PtrToStructure<Guid>(filter.ProviderKey);
                    if (providerKey != WindowsWfpPolicySession.ProviderKey)
                    {
                        continue;
                    }

                    if (filter.FilterId == 0)
                    {
                        throw new InvalidOperationException(
                            "A filter returned for the DuskFlowFence provider has an invalid identifier.");
                    }

                    filterIds.Add(filter.FilterId);
                }
            }
            finally
            {
                if (entries != IntPtr.Zero)
                {
                    WfpNativeMethods.FwpmFreeMemory0(ref entries);
                }
            }
        }
    }

    private static bool ObjectExists(
        IntPtr engineHandle,
        Guid key,
        GetObjectByKey getObject,
        uint missingError,
        string operation)
    {
        var error = getObject(engineHandle, in key, out var pointer);
        if (error == missingError)
        {
            return false;
        }

        WfpNativeError.ThrowIfFailed(error, operation);
        if (pointer == IntPtr.Zero)
        {
            throw new InvalidOperationException(
                $"{operation} succeeded but returned a null pointer.");
        }

        WfpNativeMethods.FwpmFreeMemory0(ref pointer);
        return true;
    }

    private delegate uint GetObjectByKey(
        IntPtr engineHandle,
        in Guid key,
        out IntPtr value);
}
