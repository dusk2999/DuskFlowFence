using System.Text;
using DuskFlowFence.Maintenance;

namespace DuskFlowFence.Tests.Integration.Maintenance;

[TestClass]
public sealed class WindowsServiceConfigurationSnapshotTests
{
    [TestMethod]
    public void SerializerRoundTripPreservesEveryRestorableScmField()
    {
        var expected = CreateSnapshot(wasRunning: true);

        var document = WindowsServiceConfigurationSnapshotSerializer.Serialize(expected);
        var actual = WindowsServiceConfigurationSnapshotSerializer.Deserialize(document);

        Assert.IsTrue(
            WindowsServiceConfigurationSnapshotContract.SnapshotEquals(expected, actual));
        Assert.AreEqual(expected.BinaryPath, actual.BinaryPath);
        Assert.AreEqual(expected.ServiceType, actual.ServiceType);
        Assert.AreEqual(expected.StartType, actual.StartType);
        Assert.AreEqual(expected.ErrorControl, actual.ErrorControl);
        Assert.AreEqual(expected.LoadOrderGroup, actual.LoadOrderGroup);
        Assert.AreEqual(expected.TagId, actual.TagId);
        Assert.AreEqual(expected.AccountName, actual.AccountName);
        Assert.AreEqual(expected.DisplayName, actual.DisplayName);
        Assert.AreEqual(expected.Description, actual.Description);
        CollectionAssert.AreEqual(expected.Dependencies, actual.Dependencies);
        Assert.AreEqual(expected.DelayedAutoStart, actual.DelayedAutoStart);
        Assert.AreEqual(
            expected.FailureActionsOnNonCrashFailures,
            actual.FailureActionsOnNonCrashFailures);
        CollectionAssert.AreEqual(
            expected.FailureActions.Actions,
            actual.FailureActions.Actions);
        Assert.IsTrue(actual.WasRunning);
    }

    [TestMethod]
    public void SerializerRejectsPayloadChangedWithoutMatchingDigest()
    {
        var document = WindowsServiceConfigurationSnapshotSerializer.Serialize(
            CreateSnapshot(wasRunning: false));
        var json = Encoding.UTF8.GetString(document);
        var changed = Encoding.UTF8.GetBytes(
            json.Replace("\"startType\":2", "\"startType\":3", StringComparison.Ordinal));

        var exception = Assert.ThrowsExactly<InvalidDataException>(
            () => WindowsServiceConfigurationSnapshotSerializer.Deserialize(changed));

        StringAssert.Contains(exception.Message, "tamper");
    }

    [TestMethod]
    public void SnapshotRejectsAccountWhosePasswordCannotBeRecovered()
    {
        var snapshot = CreateSnapshot(wasRunning: true) with
        {
            AccountName = @"CONTOSO\service-user",
        };

        var exception = Assert.ThrowsExactly<InvalidDataException>(
            () => WindowsServiceConfigurationSnapshotSerializer.Serialize(snapshot));

        StringAssert.Contains(exception.Message, "unknown password");
    }

    [TestMethod]
    [DataRow(false, false, false, false, false, (int)ServiceSetupRollbackAction.None)]
    [DataRow(false, true, true, false, true, (int)ServiceSetupRollbackAction.None)]
    [DataRow(true, false, true, false, true, (int)ServiceSetupRollbackAction.RestoreExistingConfiguration)]
    [DataRow(true, true, true, false, false, (int)ServiceSetupRollbackAction.FailMissingExistingServiceSnapshot)]
    [DataRow(true, true, true, false, true, (int)ServiceSetupRollbackAction.RestoreExistingConfiguration)]
    [DataRow(false, true, false, false, false, (int)ServiceSetupRollbackAction.None)]
    [DataRow(false, true, false, true, false, (int)ServiceSetupRollbackAction.DeleteNewlyCreatedService)]
    public void RollbackTruthTableNeverDeletesAnExistingService(
        bool existingServiceRollbackRequired,
        bool preparedForInstall,
        bool hadExistingService,
        bool serviceConfigurationAttempted,
        bool hasExistingServiceSnapshot,
        int expectedValue)
    {
        var expected = (ServiceSetupRollbackAction)expectedValue;
        var actual = ServiceSetupRollbackPlanner.Decide(
            existingServiceRollbackRequired,
            preparedForInstall,
            hadExistingService,
            serviceConfigurationAttempted,
            hasExistingServiceSnapshot);

        Assert.AreEqual(expected, actual);
        if (hadExistingService)
        {
            Assert.AreNotEqual(ServiceSetupRollbackAction.DeleteNewlyCreatedService, actual);
        }
    }

    [TestMethod]
    public void ConfigurationComparisonIgnoresOnlyRuntimeState()
    {
        var running = CreateSnapshot(wasRunning: true);
        var stopped = running with { WasRunning = false };

        Assert.IsTrue(
            WindowsServiceConfigurationSnapshotContract.ConfigurationEquals(
                running,
                stopped,
                out var mismatch));
        Assert.AreEqual(string.Empty, mismatch);
        Assert.IsFalse(
            WindowsServiceConfigurationSnapshotContract.SnapshotEquals(running, stopped));

        var changedDependency = stopped with { Dependencies = ["RpcSs"] };
        Assert.IsFalse(
            WindowsServiceConfigurationSnapshotContract.ConfigurationEquals(
                running,
                changedDependency,
                out mismatch));
        Assert.AreEqual(nameof(running.Dependencies), mismatch);
    }

    [TestMethod]
    public void ProductIdentityParserRejectsArgumentsAndAcceptsOldInstallRoot()
    {
        const string oldExecutable =
            @"C:\Old DuskFlowFence\Service\DuskFlowFence.Service.exe";

        Assert.IsTrue(
            WindowsServiceProductIdentity.TryParseExecutablePath(
                $"\"{oldExecutable}\"",
                out var parsed));
        Assert.AreEqual(oldExecutable, parsed);
        Assert.IsTrue(
            WindowsServiceProductIdentity.IsExpectedServiceLayout(
                parsed,
                out var installationRoot));
        Assert.AreEqual(@"C:\Old DuskFlowFence", installationRoot);

        Assert.IsFalse(
            WindowsServiceProductIdentity.TryParseExecutablePath(
                $"\"{oldExecutable}\" --foreign-argument",
                out _));
        Assert.IsFalse(
            WindowsServiceProductIdentity.IsExpectedServiceLayout(
                @"C:\Old DuskFlowFence\Other\DuskFlowFence.Service.exe",
                out _));
    }

    [TestMethod]
    public void ProductIdentityMetadataRequiresEveryDuskFlowFenceMarker()
    {
        Assert.IsTrue(
            WindowsServiceProductIdentity.HasTrustedProductMetadata(
                "DuskFlowFence",
                "DuskFlowFence contributors",
                "DuskFlowFence.Service",
                "DuskFlowFence.Service.dll",
                "DuskFlowFence.Service",
                "DuskFlowFence.Service.dll"));
        Assert.IsFalse(
            WindowsServiceProductIdentity.HasTrustedProductMetadata(
                "DuskFlowFence",
                "Unrelated publisher",
                "DuskFlowFence.Service",
                "DuskFlowFence.Service.dll",
                "DuskFlowFence.Service",
                "DuskFlowFence.Service.dll"));
        Assert.IsFalse(
            WindowsServiceProductIdentity.HasTrustedProductMetadata(
                "DuskFlowFence",
                "DuskFlowFence contributors",
                "DuskFlowFence.Service",
                "foreign.exe",
                "DuskFlowFence.Service",
                "DuskFlowFence.Service.dll"));
    }

    private static WindowsServiceConfigurationSnapshot CreateSnapshot(bool wasRunning) =>
        new(
            WindowsServiceConfigurationSnapshotContract.CurrentSchemaVersion,
            WindowsServiceMaintenance.ServiceName,
            @"""C:\Program Files\DuskFlowFence\Service\DuskFlowFence.Service.exe""",
            ServiceType: 0x10,
            StartType: 2,
            ErrorControl: 1,
            LoadOrderGroup: "NetworkProvider",
            TagId: 7,
            AccountName: "LocalSystem",
            DisplayName: "DuskFlowFence Protection Service",
            Description: "DuskFlowFence test service",
            Dependencies: ["Tcpip", "Dnscache"],
            DelayedAutoStart: true,
            FailureActions: new WindowsServiceFailureActionsSnapshot(
                ResetPeriodSeconds: 86_400,
                RebootMessage: null,
                Command: null,
                Actions:
                [
                    new WindowsServiceActionSnapshot(Type: 1, DelayMilliseconds: 0),
                    new WindowsServiceActionSnapshot(Type: 1, DelayMilliseconds: 10_000),
                    new WindowsServiceActionSnapshot(Type: 1, DelayMilliseconds: 60_000),
                ]),
            FailureActionsOnNonCrashFailures: true,
            WasRunning: wasRunning);
}
