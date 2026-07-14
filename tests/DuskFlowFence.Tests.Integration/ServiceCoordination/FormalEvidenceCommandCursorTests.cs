using DuskFlowFence.Configuration;
using DuskFlowFence.Ipc;
using DuskFlowFence.Recovery;
using DuskFlowFence.Recovery.Windows;
using DuskFlowFence.Service.Runtime;

namespace DuskFlowFence.Tests.Integration.ServiceCoordination;

[TestClass]
public sealed class FormalEvidenceCommandCursorTests
{
    private string? _root;

    [TestCleanup]
    public void Cleanup()
    {
        if (_root is not null && Directory.Exists(_root))
        {
            Directory.Delete(_root, recursive: true);
        }
    }

    [TestMethod]
    public void CursorSurvivesServiceRestartAndContinuesWithoutReplay()
    {
        var paths = CreatePaths();
        var runId = Guid.NewGuid();
        var begin = Envelope(runId, 1, FormalEvidenceCommandKind.Begin, "capture", '1');
        var first = CreateRecorder(paths);

        Assert.AreEqual(
            FormalEvidenceCommandAcceptance.Accepted,
            first.TryAcceptCommand(begin, out var beginReceipt));
        Assert.IsNotNull(beginReceipt);

        // A new recorder is the service-restart boundary. The protected cursor,
        // not the bounded event list or process memory, owns replay prevention.
        var restarted = CreateRecorder(paths);
        Assert.AreEqual(
            FormalEvidenceCommandAcceptance.Duplicate,
            restarted.TryAcceptCommand(begin, out var duplicateReceipt));
        Assert.IsNull(duplicateReceipt);

        var probe = Envelope(runId, 2, FormalEvidenceCommandKind.Probe, "before", '2');
        Assert.AreEqual(
            FormalEvidenceCommandAcceptance.Accepted,
            restarted.TryAcceptCommand(probe, out var probeReceipt));
        Assert.AreEqual(2L, probeReceipt?.CommandSequence);

        var end = Envelope(runId, 3, FormalEvidenceCommandKind.End, "capture", '3');
        Assert.AreEqual(
            FormalEvidenceCommandAcceptance.Accepted,
            restarted.TryAcceptCommand(end, out var endReceipt));
        Assert.AreEqual(FormalEvidenceCommandKind.End, endReceipt?.Command);

        var final = CreateRecorder(paths);
        Assert.AreEqual(
            FormalEvidenceCommandAcceptance.Duplicate,
            final.TryAcceptCommand(end, out _));
    }

    [TestMethod]
    public void GapAndSameSequenceHashChangeFailClosed()
    {
        var paths = CreatePaths();
        var runId = Guid.NewGuid();
        var recorder = CreateRecorder(paths);
        var begin = Envelope(runId, 1, FormalEvidenceCommandKind.Begin, "capture", 'A');
        Assert.AreEqual(
            FormalEvidenceCommandAcceptance.Accepted,
            recorder.TryAcceptCommand(begin, out _));

        Assert.AreEqual(
            FormalEvidenceCommandAcceptance.RejectedConflict,
            recorder.TryAcceptCommand(
                Envelope(runId, 1, FormalEvidenceCommandKind.Begin, "capture", 'B'),
                out _));
        Assert.AreEqual(
            FormalEvidenceCommandAcceptance.RejectedGap,
            recorder.TryAcceptCommand(
                Envelope(runId, 3, FormalEvidenceCommandKind.End, "capture", 'C'),
                out _));

        var restarted = CreateRecorder(paths);
        Assert.AreEqual(
            FormalEvidenceCommandAcceptance.Accepted,
            restarted.TryAcceptCommand(
                Envelope(runId, 2, FormalEvidenceCommandKind.Probe, "before", 'D'),
                out _));
    }

    private DuskFlowFenceProgramDataPaths CreatePaths()
    {
        _root = Path.Combine(
            Path.GetTempPath(),
            $"DuskFlowFence-formal-cursor-{Guid.NewGuid():N}");
        return new DuskFlowFenceProgramDataPaths(_root);
    }

    private static WindowsFormalEvidenceRecorder CreateRecorder(
        DuskFlowFenceProgramDataPaths paths)
    {
        var security = new NoOpFileSecurity();
        return new WindowsFormalEvidenceRecorder(
            paths,
            security,
            security,
            new StaticSettings(),
            new RuntimeStateStore());
    }

    private static FormalEvidenceRequestEnvelope Envelope(
        Guid runId,
        long sequence,
        FormalEvidenceCommandKind command,
        string phase,
        char hashCharacter)
    {
        var now = DateTimeOffset.UtcNow;
        return new FormalEvidenceRequestEnvelope(
            new FormalEvidenceCaptureRequest
            {
                CaptureRunId = runId,
                Scenario = "service-restart",
                CandidatePayloadInventorySha256 = new string('C', 64),
                CommandSequence = sequence,
                Command = command,
                Phase = phase,
                CreatedAt = now,
                ExpiresAt = now.AddMinutes(5),
                CampusInternalQueryName = "probe.campus.invalid",
                ExternalQueryName = "probe.external.invalid",
                CampusBeaconUri = "http://172.16.206.150/cas/login.action",
            },
            new string(hashCharacter, 64));
    }

    private sealed class NoOpFileSecurity :
        IJournalFileProtector,
        IProtectedFileAccessValidator
    {
        public void Protect(string path)
        {
        }

        public void Validate(string path)
        {
        }
    }

    private sealed class StaticSettings : IServiceSettings
    {
        public SettingsSnapshot Current { get; } = new(
            1,
            new DuskFlowFenceSettings(),
            SettingsValidator.Validate(
                new DuskFlowFenceSettings(),
                requireProtectionReady: false));

        public ValueTask InitializeAsync(CancellationToken cancellationToken = default) =>
            ValueTask.CompletedTask;

        public SettingsValidationResult Validate(
            DuskFlowFenceSettings settings,
            bool requireProtectionReady) =>
            SettingsValidator.Validate(settings, requireProtectionReady);

        public ValueTask<SettingsSaveResult> SaveAsync(
            long expectedRevision,
            DuskFlowFenceSettings settings,
            CancellationToken cancellationToken = default) =>
            throw new AssertFailedException("The recorder must not save settings.");
    }
}
