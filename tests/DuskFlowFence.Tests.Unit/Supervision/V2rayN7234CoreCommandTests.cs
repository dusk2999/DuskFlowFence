using DuskFlowFence.V2rayN.Abstractions.Supervision;

namespace DuskFlowFence.Tests.Unit.Supervision;

[TestClass]
public sealed class V2rayN7234CoreCommandTests
{
    [TestMethod]
    public void XrayCommandPreservesRunArgumentsAndAddsTestFlagForValidation()
    {
        var root = Path.GetTempPath();
        var command = V2rayN7234CoreCommand.Parse(
            SupervisedCoreKind.Xray,
            ["run", "-c", "source.json"],
            root);
        var patched = Path.Combine(root, "patched.json");

        CollectionAssert.AreEqual(
            new[] { "run", "-test", "-c", Path.GetFullPath(patched) },
            command.BuildValidationArguments(patched).ToArray());
        CollectionAssert.AreEqual(
            new[] { "run", "-c", Path.GetFullPath(patched) },
            command.BuildRunArguments(patched).ToArray());
        Assert.AreEqual(Path.Combine(root, "source.json"), command.SourceConfigPath);
    }

    [TestMethod]
    public void SingBoxCommandPreservesDisableColorAndUsesCheckSubcommand()
    {
        var root = Path.GetTempPath();
        var command = V2rayN7234CoreCommand.Parse(
            SupervisedCoreKind.SingBox,
            ["run", "-c", "source.json", "--disable-color"],
            root);
        var patched = Path.Combine(root, "patched.json");

        CollectionAssert.AreEqual(
            new[] { "check", "-c", Path.GetFullPath(patched), "--disable-color" },
            command.BuildValidationArguments(patched).ToArray());
        CollectionAssert.AreEqual(
            new[] { "run", "-c", Path.GetFullPath(patched), "--disable-color" },
            command.BuildRunArguments(patched).ToArray());
    }

    [TestMethod]
    public void UnknownOrExtraArgumentsFailClosed()
    {
        Assert.ThrowsExactly<CoreSupervisionException>(() => V2rayN7234CoreCommand.Parse(
            SupervisedCoreKind.Xray,
            ["run", "-c", "source.json", "--extra"],
            Path.GetTempPath()));
        Assert.ThrowsExactly<CoreSupervisionException>(() => V2rayN7234CoreCommand.Parse(
            SupervisedCoreKind.SingBox,
            ["run", "-c", "source.json"],
            Path.GetTempPath()));
    }

    [TestMethod]
    public void CompatibilityProfileIsAnExact7234Allowlist()
    {
        Assert.IsTrue(V2rayN7234Compatibility.IsSupportedFileVersion("7.23.4"));
        Assert.IsTrue(V2rayN7234Compatibility.IsSupportedFileVersion("7.23.4.0"));
        Assert.IsFalse(V2rayN7234Compatibility.IsSupportedFileVersion("7.23.5"));
        Assert.IsFalse(V2rayN7234Compatibility.IsSupportedFileVersion("8.23.4"));
        Assert.ThrowsExactly<CoreSupervisionException>(
            () => V2rayN7234Compatibility.RequireCanonicalVersion("7.23.4.0"));
    }
}
