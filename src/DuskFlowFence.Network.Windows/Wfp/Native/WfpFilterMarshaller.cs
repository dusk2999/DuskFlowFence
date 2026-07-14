using DuskFlowFence.Network.Abstractions.Wfp;

namespace DuskFlowFence.Network.Windows.Wfp.Native;

internal static class WfpFilterMarshaller
{
    internal static FwpmFilter0 Build(
        WfpCompiledRule rule,
        WfpApplicationIdResolver applicationIdResolver,
        UnmanagedArena arena)
    {
        ArgumentNullException.ThrowIfNull(rule);
        ArgumentNullException.ThrowIfNull(applicationIdResolver);
        ArgumentNullException.ThrowIfNull(arena);

        ValidateConditionShape(rule);
        var nativeConditions = rule.Conditions
            .Select(condition => BuildCondition(condition, applicationIdResolver, arena))
            .ToArray();
        var providerKey = WfpNativeGuids.Provider;
        var weight = rule.Weight;

        return new FwpmFilter0
        {
            FilterKey = rule.Key,
            DisplayData = new FwpmDisplayData0
            {
                Name = arena.AllocateString($"DuskFlowFence: {rule.Name}"),
                Description = arena.AllocateString(
                    $"{rule.Group}; generation-scoped dynamic filter"),
            },
            ProviderKey = arena.AllocateStruct(in providerKey),
            LayerKey = rule.AddressFamily switch
            {
                WfpAddressFamily.IPv4 => WfpNativeGuids.AleAuthConnectV4,
                WfpAddressFamily.IPv6 => WfpNativeGuids.AleAuthConnectV6,
                _ => throw new ArgumentOutOfRangeException(
                    nameof(rule),
                    "The compiled rule has an unsupported address family."),
            },
            SubLayerKey = WfpNativeGuids.SubLayer,
            Weight = new FwpValue0
            {
                Type = FwpDataType.UInt64,
                PointerValue = arena.AllocateStruct(in weight),
            },
            NumberOfFilterConditions = checked((uint)nativeConditions.Length),
            FilterCondition = arena.AllocateArray(nativeConditions),
            Action = new FwpmAction0
            {
                Type = rule.Action switch
                {
                    WfpFilterAction.Block => WfpNativeConstants.ActionBlock,
                    WfpFilterAction.Permit => WfpNativeConstants.ActionPermit,
                    _ => throw new ArgumentOutOfRangeException(
                        nameof(rule),
                        "The compiled rule has an unsupported action."),
                },
            },
        };
    }

    private static FwpmFilterCondition0 BuildCondition(
        WfpCondition condition,
        WfpApplicationIdResolver applicationIdResolver,
        UnmanagedArena arena) => condition switch
        {
            WfpApplicationCondition application => BuildApplicationCondition(
                application,
                applicationIdResolver,
                arena),
            WfpInterfaceCondition interfaceCondition => BuildPointerCondition(
                WfpNativeGuids.IpLocalInterface,
                FwpDataType.UInt64,
                arena.AllocateStruct(interfaceCondition.InterfaceLuid.Value)),
            WfpNextHopInterfaceCondition nextHopInterface => BuildPointerCondition(
                WfpNativeGuids.IpNextHopInterface,
                FwpDataType.UInt64,
                arena.AllocateStruct(nextHopInterface.InterfaceLuid.Value)),
            WfpLocalAddressCondition localAddress => BuildAddressCondition(
                WfpNativeGuids.IpLocalAddress,
                localAddress.Prefix,
                arena),
            WfpRemoteAddressCondition remoteAddress => BuildRemoteAddressCondition(
                remoteAddress,
                arena),
            WfpRemotePortCondition remotePort => new FwpmFilterCondition0
            {
                FieldKey = WfpNativeGuids.IpRemotePort,
                MatchType = FwpMatchType.Equal,
                ConditionValue = new FwpConditionValue0
                {
                    Type = FwpDataType.UInt16,
                    UInt16Value = remotePort.Port,
                },
            },
            WfpProtocolCondition protocol => new FwpmFilterCondition0
            {
                FieldKey = WfpNativeGuids.IpProtocol,
                MatchType = FwpMatchType.Equal,
                ConditionValue = new FwpConditionValue0
                {
                    Type = FwpDataType.UInt8,
                    UInt8Value = (byte)protocol.Protocol,
                },
            },
            _ => throw new ArgumentException(
                $"Unsupported WFP condition type '{condition.GetType().FullName}'.",
                nameof(condition)),
        };

    private static FwpmFilterCondition0 BuildApplicationCondition(
        WfpApplicationCondition condition,
        WfpApplicationIdResolver applicationIdResolver,
        UnmanagedArena arena)
    {
        var bytes = applicationIdResolver.Resolve(condition.Application);
        var blob = new FwpByteBlob
        {
            Size = checked((uint)bytes.Length),
            Data = arena.AllocateBytes(bytes),
        };

        return BuildPointerCondition(
            WfpNativeGuids.AleApplicationId,
            FwpDataType.ByteBlob,
            arena.AllocateStruct(in blob));
    }

    private static FwpmFilterCondition0 BuildRemoteAddressCondition(
        WfpRemoteAddressCondition condition,
        UnmanagedArena arena) => BuildAddressCondition(
            WfpNativeGuids.IpRemoteAddress,
            condition.Prefix,
            arena);

    private static FwpmFilterCondition0 BuildAddressCondition(
        Guid fieldKey,
        WfpIpPrefix prefix,
        UnmanagedArena arena)
    {
        if (prefix.AddressFamily == WfpAddressFamily.IPv4)
        {
            var addressBytes = prefix.NetworkAddress.GetAddressBytes();
            var addressInHostOrder =
                ((uint)addressBytes[0] << 24) |
                ((uint)addressBytes[1] << 16) |
                ((uint)addressBytes[2] << 8) |
                addressBytes[3];
            var maskInHostOrder = prefix.PrefixLength == 0
                ? 0U
                : uint.MaxValue << (32 - prefix.PrefixLength);
            var nativePrefix = arena.Allocate(sizeof(uint) * 2);
            unsafe
            {
                var values = new Span<uint>(nativePrefix.ToPointer(), 2);
                values[0] = addressInHostOrder;
                values[1] = maskInHostOrder;
            }

            return BuildPointerCondition(
                fieldKey,
                FwpDataType.V4AddressMask,
                nativePrefix);
        }

        var nativeIpv6Prefix = arena.Allocate(17);
        unsafe
        {
            var bytes = new Span<byte>(nativeIpv6Prefix.ToPointer(), 17);
            prefix.NetworkAddress.GetAddressBytes().CopyTo(bytes);
            bytes[16] = prefix.PrefixLength;
        }

        return BuildPointerCondition(
            fieldKey,
            FwpDataType.V6AddressMask,
            nativeIpv6Prefix);
    }

    private static FwpmFilterCondition0 BuildPointerCondition(
        Guid fieldKey,
        FwpDataType dataType,
        IntPtr pointer) => new()
        {
            FieldKey = fieldKey,
            MatchType = FwpMatchType.Equal,
            ConditionValue = new FwpConditionValue0
            {
                Type = dataType,
                PointerValue = pointer,
            },
        };

    private static void ValidateConditionShape(WfpCompiledRule rule)
    {
        var duplicateTypes = rule.Conditions
            .GroupBy(static condition => condition.GetType())
            .Where(static group => group.Count() > 1)
            .Select(static group => group.Key.Name)
            .ToArray();
        if (duplicateTypes.Length != 0)
        {
            throw new ArgumentException(
                $"A native WFP rule cannot contain duplicate condition fields: " +
                string.Join(", ", duplicateTypes),
                nameof(rule));
        }

        var protocol = rule.Conditions.OfType<WfpProtocolCondition>().SingleOrDefault();
        var port = rule.Conditions.OfType<WfpRemotePortCondition>().SingleOrDefault();
        if (port is not null && protocol?.Protocol is not (WfpIpProtocol.Tcp or WfpIpProtocol.Udp))
        {
            throw new ArgumentException(
                "A remote port condition requires an explicit TCP or UDP protocol condition.",
                nameof(rule));
        }
    }
}
