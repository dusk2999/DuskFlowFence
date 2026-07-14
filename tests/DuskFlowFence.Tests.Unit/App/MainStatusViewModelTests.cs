using DuskFlowFence.App.Core;
using DuskFlowFence.Domain;

namespace DuskFlowFence.Tests.Unit.App;

[TestClass]
public sealed class MainStatusViewModelTests
{
    [TestMethod]
    public void ViewModelShowsOnlyVerifiedStatusAndClearsItOnDisconnect()
    {
        var viewModel = new MainStatusViewModel();

        Assert.IsFalse(viewModel.IsServiceAvailable);
        Assert.AreEqual("不可用", viewModel.Current.OverallState);

        viewModel.ApplyVerifiedStatus(AppTestData.ReadyStatus());

        Assert.IsTrue(viewModel.IsServiceAvailable);
        Assert.AreEqual("已保护", viewModel.Current.OverallState);
        Assert.Contains("校园有线", viewModel.Current.CampusInterface, StringComparison.Ordinal);
        Assert.Contains("手机热点", viewModel.Current.MobileInterface, StringComparison.Ordinal);
        Assert.AreEqual("7.23.4", viewModel.Current.V2rayNVersion);
        Assert.AreEqual("sing-box", viewModel.Current.CoreKind);
        Assert.AreEqual("node-7B2F", viewModel.Current.ActiveNode);
        Assert.AreEqual("正常", viewModel.Current.CampusInternalHealth);
        Assert.AreEqual("正常", viewModel.Current.MobilePublicHealth);

        viewModel.ApplyConnection(new ServiceConnectionChanged(
            ServiceConnectionState.Disconnected,
            "ipc.read.failed",
            "连接已中断"));

        Assert.IsFalse(viewModel.IsServiceAvailable);
        Assert.AreEqual("不可用", viewModel.Current.OverallState);
        Assert.AreEqual("不可用", viewModel.Current.DnsMode);
        Assert.Contains("不能确认", viewModel.Current.StateDetail, StringComparison.Ordinal);
    }

    [TestMethod]
    public void CampusOverrideIsRenderedAsExplicitHighRiskState()
    {
        var snapshot = AppTestData.ReadyStatus(
            state: ProtectionState.CampusOverride,
            outageId: new OutageId(9));

        var presentation = StatusPresenter.FromVerifiedSnapshot(snapshot);

        Assert.AreEqual("临时授权", presentation.OverallState);
        Assert.IsTrue(presentation.IsHighRisk);
        Assert.IsTrue(presentation.CanRevokeAuthorization);
        Assert.Contains("高风险", presentation.Authorization, StringComparison.Ordinal);
    }
}
