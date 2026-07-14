using DuskFlowFence.Service.Runtime;

namespace DuskFlowFence.Tests.Integration.ServiceObservation;

[TestClass]
public sealed class RuntimeConfigurationFingerprintTests
{
    [TestMethod]
    public void ManagedBackupPathNormalizesToStableLogicalCoreIdentity()
    {
        const string logical = @"C:\v2rayN\bin\xray\xray.exe";
        const string backup =
            @"C:\v2rayN\bin\xray\xray.duskflowfence-original-0123456789abcdef0123456789abcdef.exe";

        Assert.AreEqual(
            Path.GetFullPath(logical),
            RuntimeConfigurationFingerprint.NormalizeCoreIdentityPath(backup));
        Assert.AreEqual(
            Path.GetFullPath(logical),
            RuntimeConfigurationFingerprint.NormalizeCoreIdentityPath(logical));
    }

    [TestMethod]
    public void SimilarExternalFileNameIsNotNormalized()
    {
        const string external =
            @"C:\v2rayN\bin\xray\xray.duskflowfence-original-user-copy.exe";

        Assert.AreEqual(
            Path.GetFullPath(external),
            RuntimeConfigurationFingerprint.NormalizeCoreIdentityPath(external));
    }
}
