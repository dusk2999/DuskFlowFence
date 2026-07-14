using DuskFlowFence.Service.Runtime;

namespace DuskFlowFence.Tests.Integration.ServiceObservation;

[TestClass]
public sealed class V2rayNCoreProcessSelectorTests
{
    private const string ShimHash =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string ActualHash =
        "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    private static readonly string ShimPath = Path.GetFullPath(@"C:\v2rayN\bin\xray.exe");
    private static readonly string ActualPath = Path.GetFullPath(
        @"C:\v2rayN\bin\xray.duskflowfence-original-session.exe");

    [TestMethod]
    public void ExactShimParentAndActualChildSelectActualCore()
    {
        var selection = V2rayNCoreProcessSelector.Select(
            [
                Candidate(100, null, ShimPath, ShimHash),
                Candidate(101, 100, ActualPath, ActualHash),
            ],
            Expected());

        Assert.AreEqual(V2rayNCoreSelectionState.Ready, selection.State);
        Assert.AreEqual(101, selection.Core?.ProcessId);
        Assert.AreEqual(ActualPath, selection.Core?.Path);
    }

    [TestMethod]
    public void AdditionalRogueCoreMakesSupervisedTopologyUnsupported()
    {
        var selection = V2rayNCoreProcessSelector.Select(
            [
                Candidate(100, null, ShimPath, ShimHash),
                Candidate(101, 100, ActualPath, ActualHash),
                Candidate(102, null, @"C:\v2rayN\bin\sing-box.exe", ActualHash,
                    kind: "SingBox"),
            ],
            Expected());

        Assert.AreEqual(
            V2rayNCoreSelectionState.UnsupportedTopology,
            selection.State);
        Assert.IsNull(selection.Core);
    }

    [TestMethod]
    public void ActualWithoutExactShimParentIsUnsupported()
    {
        var selection = V2rayNCoreProcessSelector.Select(
            [
                Candidate(100, null, ShimPath, ShimHash),
                Candidate(101, 999, ActualPath, ActualHash),
            ],
            Expected());

        Assert.AreEqual(
            V2rayNCoreSelectionState.UnsupportedTopology,
            selection.State);
    }

    [TestMethod]
    public void ShimWaitingForActualIsReloadingNotReady()
    {
        var selection = V2rayNCoreProcessSelector.Select(
            [Candidate(100, null, ShimPath, ShimHash)],
            Expected());

        Assert.AreEqual(V2rayNCoreSelectionState.Reloading, selection.State);
        Assert.IsNull(selection.Core);
    }

    [TestMethod]
    public void DuplicateProcessesAtSamePathAreNotCollapsed()
    {
        var selection = V2rayNCoreProcessSelector.Select(
            [
                Candidate(100, null, ShimPath, ShimHash),
                Candidate(101, null, ShimPath, ShimHash),
            ],
            expected: null);

        Assert.AreEqual(
            V2rayNCoreSelectionState.UnsupportedTopology,
            selection.State);
    }

    private static ExpectedSupervisedCore Expected() => new(
        "Xray",
        ShimPath,
        ActualPath,
        ShimHash,
        ActualHash);

    private static V2rayNCoreProcessCandidate Candidate(
        int processId,
        int? parentProcessId,
        string path,
        string sha256,
        string kind = "Xray") => new(
            kind,
            Path.GetFullPath(path),
            processId,
            parentProcessId,
            sha256);
}
