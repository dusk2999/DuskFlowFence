using System.Runtime.InteropServices;
using DuskFlowFence.Network.Abstractions.Wfp;
using DuskFlowFence.Network.Windows;
using DuskFlowFence.Network.Windows.Wfp;
using DuskFlowFence.Network.Windows.Wfp.Native;

namespace DuskFlowFence.Tests.Integration.Wfp;

[TestClass]
public sealed class WindowsWfpIntegrationTests
{
    [TestMethod]
    public void GenerationPolicyAllowsOrderedStagesButRejectsStaleRuleSets()
    {
        Assert.IsFalse(WindowsWfpPolicySession.ShouldReplaceRuleSet(7, "same", 7, "same"));
        Assert.IsTrue(WindowsWfpPolicySession.ShouldReplaceRuleSet(7, "arming", 7, "supervised-core"));
        Assert.IsTrue(WindowsWfpPolicySession.ShouldReplaceRuleSet(7, "supervised-core", 8, "target"));

        var staleFailure = Assert.Throws<InvalidOperationException>(() =>
            WindowsWfpPolicySession.ShouldReplaceRuleSet(7, "active", 6, "stale"));
        StringAssert.Contains(staleFailure.Message, "Stale WFP generation 6");
    }

    [TestMethod]
    public void CommitGuardRejectsChangedEpochWithoutNativeMutation()
    {
        long environmentEpoch = 1;
        var commitGuard = new WfpTransactionCommitGuard(
            () => Volatile.Read(ref environmentEpoch) == 1,
            "integration environment epoch changed");

        WindowsWfpPolicySession.EnsureTransactionCommitAllowed(commitGuard);
        _ = Interlocked.Increment(ref environmentEpoch);

        var rejection = Assert.ThrowsExactly<WfpTransactionCommitRejectedException>(() =>
            WindowsWfpPolicySession.EnsureTransactionCommitAllowed(commitGuard));
        StringAssert.Contains(rejection.Message, "environment epoch changed");
    }

    [TestMethod]
    public void ReadOnlyCapabilityProbeFindsRequiredAleFieldsWithoutClaimingMutation()
    {
        var report = WindowsWfpCapabilityProbe.ProbeReadOnly();

        Assert.IsTrue(report.IsWindows);
        Assert.AreEqual(WfpMutationCapability.NotTested, report.MutationCapability);
        Assert.IsTrue(
            report.ApplicationIdResolutionSucceeded,
            "The read-only ALE_APP_ID resolution check failed.");
        Assert.IsTrue(report.Diagnostics.Any(static diagnostic =>
            diagnostic.Code == "WFP_MUTATION_NOT_TESTED"));

        if (!report.RequiredReadOnlyCapabilitiesPresent)
        {
            Assert.IsTrue(report.Diagnostics.Any(static diagnostic =>
                diagnostic.Code == "WFP_LAYER_READ_ACCESS_DENIED" &&
                diagnostic.NativeErrorCode == 5));
            Assert.Inconclusive(
                "The non-elevated process opened a dynamic engine session, but BFE denied " +
                "read access to ALE layer metadata. No WFP capability success was reported. " +
                string.Join(
                    Environment.NewLine,
                    report.Diagnostics.Select(static diagnostic =>
                        $"{diagnostic.Code}: {diagnostic.Message}")));
        }
    }

    [TestMethod]
    public void NextHopInterfaceUsesDocumentedGuidUInt64AndRequiredCapability()
    {
        var interfaceLuid = new WfpInterfaceLuid(0x1122334455667788);
        var rule = new WfpCompiledRule(
            Guid.NewGuid(),
            "Next-hop marshalling probe",
            WfpGuardGroup.ServiceProbeGuard,
            WfpAddressFamily.IPv4,
            WfpFilterAction.Block,
            WfpRuleWeights.ApplicationInterfaceBlock,
            [new WfpNextHopInterfaceCondition(interfaceLuid)]);
        using var arena = new UnmanagedArena();

        var native = WfpFilterMarshaller.Build(
            rule,
            new WfpApplicationIdResolver(),
            arena);
        var condition = Marshal.PtrToStructure<FwpmFilterCondition0>(
            native.FilterCondition);

        Assert.AreEqual(
            new Guid("93ae8f5b-7f6f-4719-98c8-14e97429ef04"),
            WfpNativeGuids.IpNextHopInterface);
        Assert.AreEqual(WfpNativeGuids.IpNextHopInterface, condition.FieldKey);
        Assert.AreEqual(FwpDataType.UInt64, condition.ConditionValue.Type);
        Assert.AreEqual(
            interfaceLuid.Value,
            unchecked((ulong)Marshal.ReadInt64(condition.ConditionValue.PointerValue)));
        Assert.AreEqual(
            WfpNativeGuids.IpNextHopInterface,
            WfpNativeGuids.RequiredConditions["IP_NEXTHOP_INTERFACE"]);
    }

    [TestMethod]
    [DoNotParallelize]
    public async Task DynamicSessionReplacesOrderedStagesAndCleansItsUniqueTemporaryFilter()
    {
        WindowsWfpPolicySession? session = null;
        ulong filterId = 0;

        try
        {
            var initialOwnedObjects = WindowsWfpFilterInspector.InspectOwnedObjects();
            if (!initialOwnedObjects.IsClean)
            {
                Assert.Inconclusive(
                    "Another DuskFlowFence WFP session is already active, so the isolated ownership test cannot run.");
            }

            var inventory = await new WindowsNetworkInventory().CaptureAsync();
            var interfaceLuid = inventory.Interfaces
                .Where(static adapter => adapter.InterfaceLuid is not null)
                .Select(static adapter => adapter.InterfaceLuid!.Value)
                .FirstOrDefault();
            if (interfaceLuid == 0)
            {
                Assert.Inconclusive(
                    "No Windows interface LUID was available for the temporary filter test.");
            }

            try
            {
                session = WindowsWfpPolicySession.Open();
            }
            catch (WfpNativeException exception) when (exception.IsAccessDenied)
            {
                Assert.Inconclusive(
                    "The read-only WFP probe succeeded, but this process is not elevated; " +
                    "filter mutation and cleanup were not reported as successful. " +
                    exception.Message);
            }

            var processPath = Environment.ProcessPath;
            Assert.IsNotNull(processPath);
            var application = new WfpApplicationPath(processPath);
            var uniqueRule = new WfpCompiledRule(
                Guid.NewGuid(),
                $"Integration cleanup probe {Guid.NewGuid():N}",
                WfpGuardGroup.ServiceProbeGuard,
                WfpAddressFamily.IPv4,
                WfpFilterAction.Block,
                WfpRuleWeights.ApplicationInterfaceBlock,
                [
                    new WfpApplicationCondition(application),
                    new WfpInterfaceCondition(new WfpInterfaceLuid(interfaceLuid)),
                    new WfpNextHopInterfaceCondition(new WfpInterfaceLuid(interfaceLuid)),
                    new WfpLocalAddressCondition(WfpIpPrefix.Parse("192.0.2.1/32")),
                    new WfpRemoteAddressCondition(WfpIpPrefix.Parse("192.0.2.255/32")),
                    new WfpProtocolCondition(WfpIpProtocol.Tcp),
                    new WfpRemotePortCondition(65534),
                ]);

            var initialRuleSet = new WfpCompiledRuleSet(1, [uniqueRule]);
            session.ReplaceRuleSet(initialRuleSet);
            var initialFilterId = session.ActiveFilterIds.Single();
            Assert.IsTrue(WindowsWfpFilterInspector.Exists(initialFilterId));

            session.ReplaceRuleSet(initialRuleSet);
            Assert.AreEqual(
                initialFilterId,
                session.ActiveFilterIds.Single(),
                "An identical rule set in the active generation should be idempotent.");

            var replacementRule = new WfpCompiledRule(
                Guid.NewGuid(),
                $"Integration replacement probe {Guid.NewGuid():N}",
                WfpGuardGroup.ServiceProbeGuard,
                WfpAddressFamily.IPv4,
                WfpFilterAction.Block,
                WfpRuleWeights.ApplicationInterfaceBlock,
                [
                    new WfpApplicationCondition(application),
                    new WfpInterfaceCondition(new WfpInterfaceLuid(interfaceLuid)),
                    new WfpNextHopInterfaceCondition(new WfpInterfaceLuid(interfaceLuid)),
                    new WfpLocalAddressCondition(WfpIpPrefix.Parse("192.0.2.1/32")),
                    new WfpRemoteAddressCondition(WfpIpPrefix.Parse("192.0.2.254/32")),
                    new WfpProtocolCondition(WfpIpProtocol.Tcp),
                    new WfpRemotePortCondition(65534),
                ]);
            session.ReplaceRuleSet(new WfpCompiledRuleSet(1, [replacementRule]));
            var replacementFilterId = session.ActiveFilterIds.Single();
            Assert.AreEqual(1L, session.ActiveGeneration);
            Assert.AreNotEqual(initialFilterId, replacementFilterId);
            Assert.IsFalse(
                WindowsWfpFilterInspector.Exists(initialFilterId),
                "The previous stage filter remained after same-generation replacement.");
            Assert.IsTrue(WindowsWfpFilterInspector.Exists(replacementFilterId));

            session.ReplaceRuleSet(new WfpCompiledRuleSet(2, [replacementRule]));
            filterId = session.ActiveFilterIds.Single();
            Assert.AreEqual(2L, session.ActiveGeneration);
            var staleFailure = Assert.Throws<InvalidOperationException>(() =>
                session.ReplaceRuleSet(new WfpCompiledRuleSet(1, [uniqueRule])));
            StringAssert.Contains(staleFailure.Message, "Stale WFP generation");
            Assert.AreEqual(
                filterId,
                session.ActiveFilterIds.Single(),
                "A stale rule set must not mutate the active filters.");
            Assert.IsTrue(WindowsWfpFilterInspector.Exists(filterId));
            var activeOwnedObjects = WindowsWfpFilterInspector.InspectOwnedObjects();
            Assert.IsTrue(activeOwnedObjects.ProviderPresent);
            Assert.IsTrue(activeOwnedObjects.SubLayerPresent);
            CollectionAssert.Contains(activeOwnedObjects.FilterIds.ToArray(), filterId);

            session.Dispose();
            session = null;

            Assert.IsFalse(
                WindowsWfpFilterInspector.Exists(filterId),
                "The dynamic filter remained after its owning engine session closed.");
            Assert.IsTrue(
                WindowsWfpFilterInspector.InspectOwnedObjects().IsClean,
                "A DuskFlowFence provider, sublayer, or filter remained after the dynamic session closed.");
        }
        catch (WfpNativeException exception) when (exception.IsAccessDenied)
        {
            Assert.Inconclusive(
                "This process cannot mutate WFP; the integration test did not report " +
                "provider, sublayer, filter, transaction, or cleanup success. " +
                exception.Message);
        }
        finally
        {
            session?.Dispose();
        }
    }
}
