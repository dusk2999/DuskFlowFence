using System.Collections.Concurrent;
using System.Security.Cryptography;
using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;
using DuskFlowFence.Network.Abstractions.Wfp;
using DuskFlowFence.Service;
using DuskFlowFence.Service.Coordination;
using DuskFlowFence.Service.Runtime;

namespace DuskFlowFence.Tests.Integration.ServiceCoordination;

[TestClass]
public sealed class WorkerStartupSequenceTests
{
    private static readonly string[] ExpectedStartupEvents =
    [
        "recover",
        "components.validate",
        "secret.initialize",
        "settings.initialize",
        "facts.capture",
    ];
    private static readonly string[] ExpectedComponentFailureEvents =
        ["recover", "components.validate"];
    private static readonly string[] ExpectedSecretFailureEvents =
        ["recover", "components.validate", "secret.initialize"];
    private static readonly string[] ExpectedSettingsFailureEvents =
    [
        "recover",
        "components.validate",
        "secret.initialize",
        "settings.initialize",
    ];
    private static readonly string[] ExpectedRecoveryFailureEvents = ["recover"];

    [TestMethod]
    public async Task TransientFactsFailureCannotPreemptDurableStartupRecovery()
    {
        var events = new ConcurrentQueue<string>();
        var settings = new RecordingSettings(events);
        var executor = new RecordingExecutor(events);
        var factsFailure = new IOException("simulated inventory failure");
        var facts = new ThrowingFactsSource(events, factsFailure);

        var observed = await Assert.ThrowsExactlyAsync<IOException>(() =>
            WorkerStartupSequence.RunAsync(
                executor,
                RecordStep(events, "components.validate"),
                RecordStep(events, "secret.initialize"),
                settings,
                async token =>
                {
                    _ = await facts.CaptureAsync(
                        generation: 1,
                        protectionSessionRequested: false,
                        token);
                },
                CancellationToken.None));

        Assert.AreSame(factsFailure, observed);
        CollectionAssert.AreEqual(
            ExpectedStartupEvents,
            events.ToArray());
    }

    [TestMethod]
    public async Task MissingComponentCannotPreemptDurableStartupRecovery()
    {
        var events = new ConcurrentQueue<string>();
        var componentFailure = new FileNotFoundException("simulated missing helper");

        var observed = await Assert.ThrowsExactlyAsync<FileNotFoundException>(() =>
            WorkerStartupSequence.RunAsync(
                new RecordingExecutor(events),
                RecordStep(events, "components.validate", componentFailure),
                RecordStep(events, "secret.initialize"),
                new RecordingSettings(events),
                _ => Task.CompletedTask,
                CancellationToken.None));

        Assert.AreSame(componentFailure, observed);
        CollectionAssert.AreEqual(
            ExpectedComponentFailureEvents,
            events.ToArray());
    }

    [TestMethod]
    public async Task CorruptFingerprintSecretCannotPreemptDurableStartupRecovery()
    {
        var events = new ConcurrentQueue<string>();
        var secretFailure = new CryptographicException("simulated DPAPI failure");

        var observed = await Assert.ThrowsExactlyAsync<CryptographicException>(() =>
            WorkerStartupSequence.RunAsync(
                new RecordingExecutor(events),
                RecordStep(events, "components.validate"),
                RecordStep(events, "secret.initialize", secretFailure),
                new RecordingSettings(events),
                _ => Task.CompletedTask,
                CancellationToken.None));

        Assert.AreSame(secretFailure, observed);
        CollectionAssert.AreEqual(
            ExpectedSecretFailureEvents,
            events.ToArray());
    }

    [TestMethod]
    public async Task InvalidSettingsCannotPreemptDurableStartupRecovery()
    {
        var events = new ConcurrentQueue<string>();
        var settingsFailure = new InvalidDataException("simulated settings failure");

        var observed = await Assert.ThrowsExactlyAsync<InvalidDataException>(() =>
            WorkerStartupSequence.RunAsync(
                new RecordingExecutor(events),
                RecordStep(events, "components.validate"),
                RecordStep(events, "secret.initialize"),
                new RecordingSettings(events, settingsFailure),
                _ => Task.CompletedTask,
                CancellationToken.None));

        Assert.AreSame(settingsFailure, observed);
        CollectionAssert.AreEqual(
            ExpectedSettingsFailureEvents,
            events.ToArray());
    }

    [TestMethod]
    public async Task RecoveryFailureStopsEveryLaterBootstrapRead()
    {
        var events = new ConcurrentQueue<string>();
        var recoveryFailure = new IOException("simulated recovery failure");

        var observed = await Assert.ThrowsExactlyAsync<IOException>(() =>
            WorkerStartupSequence.RunAsync(
                new RecordingExecutor(events, recoveryFailure),
                RecordStep(events, "components.validate"),
                RecordStep(events, "secret.initialize"),
                new RecordingSettings(events),
                _ => Task.CompletedTask,
                CancellationToken.None));

        Assert.AreSame(recoveryFailure, observed);
        CollectionAssert.AreEqual(ExpectedRecoveryFailureEvents, events.ToArray());
    }

    [TestMethod]
    public void ComponentIdentityDerivationDoesNotRequireInstalledFiles()
    {
        var installRoot = Path.Combine(
            Path.GetTempPath(),
            $"duskflowfence-missing-{Guid.NewGuid():N}");
        var serviceDirectory = Path.Combine(installRoot, "Service");
        var servicePath = Path.Combine(
            serviceDirectory,
            "DuskFlowFence.Service.exe");

        var layout = ServiceComponentLayout.Create(servicePath, serviceDirectory);

        Assert.AreEqual(
            Path.Combine(installRoot, "CoreShim", "DuskFlowFence.CoreShim.exe"),
            layout.ProtectionExecutables.CoreShim);
        Assert.AreEqual(
            Path.Combine(installRoot, "App", "DuskFlowFence.App.exe"),
            layout.TrustedAppPath);
        Assert.ThrowsExactly<FileNotFoundException>(
            layout.ValidateRuntimeComponents);
    }

    private static Func<CancellationToken, ValueTask> RecordStep(
        ConcurrentQueue<string> events,
        string name,
        Exception? failure = null)
    {
        return _ =>
        {
            events.Enqueue(name);
            return failure is null
                ? ValueTask.CompletedTask
                : ValueTask.FromException(failure);
        };
    }

    private sealed class RecordingSettings(
        ConcurrentQueue<string> events,
        Exception? failure = null) :
        IServiceSettings
    {
        private static readonly DuskFlowFenceSettings Settings = new();
        private static readonly SettingsValidationResult Validation =
            SettingsValidator.Validate(Settings, requireProtectionReady: false);

        public SettingsSnapshot Current { get; } = new(1, Settings, Validation);

        public ValueTask InitializeAsync(
            CancellationToken cancellationToken = default)
        {
            events.Enqueue("settings.initialize");
            return failure is null
                ? ValueTask.CompletedTask
                : ValueTask.FromException(failure);
        }

        public SettingsValidationResult Validate(
            DuskFlowFenceSettings settings,
            bool requireProtectionReady) => Validation;

        public ValueTask<SettingsSaveResult> SaveAsync(
            long expectedRevision,
            DuskFlowFenceSettings settings,
            CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
    }

    private sealed class RecordingExecutor(
        ConcurrentQueue<string> events,
        Exception? failure = null) :
        IProtectionActionExecutor
    {
        public ValueTask RecoverUnfinishedSessionAsync(CancellationToken cancellationToken)
        {
            events.Enqueue("recover");
            return failure is null
                ? ValueTask.CompletedTask
                : ValueTask.FromException(failure);
        }

        public ValueTask ExecuteAsync(
            PolicySnapshot snapshot,
            PolicyAction action,
            WfpTransactionCommitGuard commitGuard,
            CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public ValueTask EmergencyTightenAsync(
            long generation,
            string reasonCode,
            CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public ValueTask EmergencyStopManagedTrafficAsync(
            string reasonCode,
            CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }

    private sealed class ThrowingFactsSource(
        ConcurrentQueue<string> events,
        Exception failure) : IProtectionFactsSource
    {
        public ValueTask<ProtectionFacts> CaptureAsync(
            long generation,
            bool protectionSessionRequested,
            CancellationToken cancellationToken)
        {
            events.Enqueue("facts.capture");
            return ValueTask.FromException<ProtectionFacts>(failure);
        }
    }
}
