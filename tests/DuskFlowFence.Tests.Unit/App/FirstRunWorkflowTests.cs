using DuskFlowFence.App.Core;
using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;

namespace DuskFlowFence.Tests.Unit.App;

[TestClass]
public sealed class FirstRunWorkflowTests
{
    [TestMethod]
    public void UnknownOrFailedServiceCheckBlocksFirstRunCompletion()
    {
        var settings = AppTestData.ReadySettings();

        var unknown = FirstRunReadinessEvaluator.Evaluate(
            settings,
            WizardServiceChecks.Unknown);
        var failedChecks = WizardServiceChecks.FromVerifiedStatus(
            AppTestData.ReadyStatus() with
            {
                LeakSelfTest = LeakSelfTestStatus.NotRun,
            });
        var failed = FirstRunReadinessEvaluator.Evaluate(settings, failedChecks);

        Assert.IsFalse(unknown.CanComplete);
        Assert.IsFalse(failed.CanComplete);
        CollectionAssert.Contains(
            failed.BlockingCodes.ToArray(),
            "wizard.leak.ipv4");
    }

    [TestMethod]
    public async Task CompletionPersistsFirstRunFlagOnlyAfterEveryCheckPasses()
    {
        var repository = new RecordingSettingsRepository();
        var workflow = new FirstRunWorkflow(new SettingsWorkflow(repository));
        var settings = AppTestData.ReadySettings();
        var checks = WizardServiceChecks.FromVerifiedStatus(AppTestData.ReadyStatus());

        var result = await workflow.CompleteAsync(settings, checks);

        Assert.IsTrue(result.Saved);
        Assert.IsNotNull(repository.Saved);
        Assert.IsTrue(repository.Saved.FirstRunCompleted);
    }

    [TestMethod]
    public async Task DraftAlwaysKeepsFirstRunIncomplete()
    {
        var repository = new RecordingSettingsRepository();
        var workflow = new FirstRunWorkflow(new SettingsWorkflow(repository));

        var result = await workflow.SaveDraftAsync(
            AppTestData.ReadySettings(firstRunCompleted: true));

        Assert.IsTrue(result.Saved);
        Assert.IsNotNull(repository.Saved);
        Assert.IsFalse(repository.Saved.FirstRunCompleted);
    }

    private sealed class RecordingSettingsRepository : ISettingsRepository
    {
        public DuskFlowFenceSettings? Saved { get; private set; }

        public ValueTask<DuskFlowFenceSettings> LoadAsync(
            CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Saved ?? new DuskFlowFenceSettings());

        public ValueTask SaveAsync(
            DuskFlowFenceSettings settings,
            CancellationToken cancellationToken = default)
        {
            Saved = settings;
            return ValueTask.CompletedTask;
        }
    }
}
