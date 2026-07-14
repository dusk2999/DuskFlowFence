using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Threading.Channels;
using DuskFlowFence.Domain;
using DuskFlowFence.Network.Abstractions.Wfp;
using DuskFlowFence.Service.Coordination;

namespace DuskFlowFence.Tests.Integration.ServiceCoordination;

[TestClass]
public sealed class ProtectionCoordinatorTests
{
    [TestMethod]
    public async Task WorkerOwnedStartupRecoveryPrecedesObservationWithoutCoordinatorDuplicate()
    {
        var executor = new RecordingExecutor();
        var facts = new RecordingFactsSource(executor, includeMobile: true);
        var notifications = new RecordingNotifications(executor.Events);
        var coordinator = new ProtectionCoordinator(
            facts,
            executor,
            notifications,
            PolicySettings.Default);
        using var cancellation = new CancellationTokenSource();
        var run = coordinator.RunAsync(cancellation.Token);
        try
        {
            _ = await notifications.Statuses.Reader.ReadAsync(cancellation.Token);
            var startupEvents = executor.Events.ToArray().ToList();
            var firstCaptureIndex = startupEvents.IndexOf("capture:1");
            Assert.IsGreaterThanOrEqualTo(
                lowerBound: 0,
                value: firstCaptureIndex,
                message: $"Initial capture was absent: {string.Join(",", startupEvents)}");
            Assert.AreEqual(
                0,
                startupEvents.Count(static value => value == "recover"),
                $"Coordinator duplicated Worker-owned recovery: {string.Join(",", startupEvents)}");

            var arming = await coordinator.StartProtectionAsync(cancellation.Token);
            Assert.AreEqual(ProtectionState.Arming, arming.State);

            coordinator.QueueObservation();
            var protectedSnapshot = await ReadStateAsync(
                notifications.Statuses.Reader,
                ProtectionState.Protected,
                cancellation.Token);
            var generationEvents = executor.Events
                .Where(value => value.StartsWith(
                    $"g{protectedSnapshot.Generation}:",
                    StringComparison.Ordinal))
                .ToArray();
            var relaxIndex = Array.IndexOf(
                generationEvents,
                $"g{protectedSnapshot.Generation}:RelaxVerifiedPaths");
            var publishIndex = Array.IndexOf(
                generationEvents,
                $"g{protectedSnapshot.Generation}:publish");
            Assert.IsGreaterThanOrEqualTo(
                lowerBound: 0,
                value: relaxIndex,
                message: $"Relaxation was absent: {string.Join(",", generationEvents)}");
            Assert.IsLessThan(
                upperBound: publishIndex,
                value: relaxIndex,
                message: $"Expected relaxation before publish, got: {string.Join(",", generationEvents)}");
        }
        finally
        {
            await StopAsync(cancellation, run);
        }
    }

    [TestMethod]
    public async Task SteadyObservationsDoNotRebuildAndForcedRuntimeChangeRebuildsOnce()
    {
        var executor = new RecordingExecutor();
        var facts = new RecordingFactsSource(executor, includeMobile: true);
        var notifications = new RecordingNotifications(executor.Events);
        var coordinator = new ProtectionCoordinator(
            facts,
            executor,
            notifications,
            PolicySettings.Default);
        using var cancellation = new CancellationTokenSource();
        var run = coordinator.RunAsync(cancellation.Token);
        try
        {
            _ = await notifications.Statuses.Reader.ReadAsync(cancellation.Token);
            _ = await coordinator.StartProtectionAsync(cancellation.Token);
            coordinator.QueueObservation();
            _ = await ReadStateAsync(
                notifications.Statuses.Reader,
                ProtectionState.Protected,
                cancellation.Token);

            var configureBefore = executor.Events.Count(static value => value.EndsWith(
                $":{PolicyActionKind.ConfigureTrafficMatrix}",
                StringComparison.Ordinal));
            var terminateBefore = executor.Events.Count(static value => value.EndsWith(
                $":{PolicyActionKind.TerminateDisallowedManagedConnections}",
                StringComparison.Ordinal));

            coordinator.QueueObservation();
            _ = await ReadStateAsync(
                notifications.Statuses.Reader,
                ProtectionState.Protected,
                cancellation.Token);
            coordinator.QueueObservation();
            _ = await ReadStateAsync(
                notifications.Statuses.Reader,
                ProtectionState.Protected,
                cancellation.Token);

            Assert.AreEqual(
                configureBefore,
                executor.Events.Count(static value => value.EndsWith(
                    $":{PolicyActionKind.ConfigureTrafficMatrix}",
                    StringComparison.Ordinal)));
            Assert.AreEqual(
                terminateBefore,
                executor.Events.Count(static value => value.EndsWith(
                    $":{PolicyActionKind.TerminateDisallowedManagedConnections}",
                    StringComparison.Ordinal)));

            coordinator.QueueRuntimeReconciliation();
            _ = await ReadStateAsync(
                notifications.Statuses.Reader,
                ProtectionState.Protected,
                cancellation.Token);

            Assert.AreEqual(
                configureBefore + 1,
                executor.Events.Count(static value => value.EndsWith(
                    $":{PolicyActionKind.ConfigureTrafficMatrix}",
                    StringComparison.Ordinal)));
            Assert.AreEqual(
                terminateBefore + 1,
                executor.Events.Count(static value => value.EndsWith(
                    $":{PolicyActionKind.TerminateDisallowedManagedConnections}",
                    StringComparison.Ordinal)));

            coordinator.QueueObservation();
            _ = await ReadStateAsync(
                notifications.Statuses.Reader,
                ProtectionState.Protected,
                cancellation.Token);
            Assert.AreEqual(
                configureBefore + 1,
                executor.Events.Count(static value => value.EndsWith(
                    $":{PolicyActionKind.ConfigureTrafficMatrix}",
                    StringComparison.Ordinal)));
            Assert.AreEqual(
                terminateBefore + 1,
                executor.Events.Count(static value => value.EndsWith(
                    $":{PolicyActionKind.TerminateDisallowedManagedConnections}",
                    StringComparison.Ordinal)));
        }
        finally
        {
            await StopAsync(cancellation, run);
        }
    }

    [TestMethod]
    public async Task ConfigurationFailureTightensAndNeverPublishesPrompt()
    {
        var executor = new RecordingExecutor
        {
            ThrowOn = PolicyActionKind.ConfigureDnsBroker,
        };
        var facts = new RecordingFactsSource(executor, includeMobile: false);
        var notifications = new RecordingNotifications(executor.Events);
        var coordinator = new ProtectionCoordinator(
            facts,
            executor,
            notifications,
            PolicySettings.Default);
        using var cancellation = new CancellationTokenSource();
        var run = coordinator.RunAsync(cancellation.Token);
        try
        {
            _ = await notifications.Statuses.Reader.ReadAsync(cancellation.Token);
            var contextBeforeFailure = coordinator.CurrentContext;

            await Assert.ThrowsExactlyAsync<ProtectionCoordinatorException>(async () =>
            {
                _ = await coordinator.StartProtectionAsync(cancellation.Token);
            });

            Assert.IsTrue(executor.Events.Any(value => value.StartsWith(
                "emergency:",
                StringComparison.Ordinal)));
            Assert.AreEqual(0, notifications.PromptCount);
            Assert.AreEqual(contextBeforeFailure, coordinator.CurrentContext);
        }
        finally
        {
            await StopAsync(cancellation, run);
        }
    }

    [TestMethod]
    public async Task MobileLossCompletesFailClosedRelaxationBeforePromptAndStatus()
    {
        var executor = new RecordingExecutor();
        var facts = new RecordingFactsSource(executor, includeMobile: false);
        var notifications = new RecordingNotifications(executor.Events);
        var coordinator = new ProtectionCoordinator(
            facts,
            executor,
            notifications,
            PolicySettings.Default);
        using var cancellation = new CancellationTokenSource();
        var run = coordinator.RunAsync(cancellation.Token);
        try
        {
            _ = await notifications.Statuses.Reader.ReadAsync(cancellation.Token);

            var blocked = await coordinator.StartProtectionAsync(cancellation.Token);

            Assert.AreEqual(ProtectionState.MobileLostBlocked, blocked.State);
            Assert.AreEqual(1, notifications.PromptCount);
            AssertOrdered(
                executor.Events,
                blocked.Generation,
                PolicyActionKind.VerifyBoundEgress.ToString(),
                PolicyActionKind.RelaxVerifiedPaths.ToString(),
                "prompt",
                "publish");
        }
        finally
        {
            await StopAsync(cancellation, run);
        }

    }

    [TestMethod]
    public async Task CurrentOutageAuthorizationRelaxesCampusOnlyBeforeHighRiskStatus()
    {
        var executor = new RecordingExecutor();
        var facts = new RecordingFactsSource(executor, includeMobile: false);
        var notifications = new RecordingNotifications(executor.Events);
        var coordinator = new ProtectionCoordinator(
            facts,
            executor,
            notifications,
            PolicySettings.Default);
        await executor.RecoverUnfinishedSessionAsync(CancellationToken.None);
        using var cancellation = new CancellationTokenSource();
        var run = coordinator.RunAsync(cancellation.Token);
        try
        {
            _ = await notifications.Statuses.Reader.ReadAsync(cancellation.Token);
            var blocked = await coordinator.StartProtectionAsync(cancellation.Token);
            var outageId = blocked.ActiveOutageId.GetValueOrDefault();

            var authorized = await coordinator.ApplyPolicyCommandAsync(
                PolicyCommand.ForOutage(
                    PolicyCommandKind.AuthorizeCampusForCurrentOutage,
                    outageId),
                cancellation.Token);

            Assert.AreEqual(ProtectionState.CampusOverride, authorized.State);
            AssertOrdered(
                executor.Events,
                authorized.Generation,
                PolicyActionKind.VerifyBoundEgress.ToString(),
                PolicyActionKind.RelaxCampusOverridePaths.ToString(),
                "publish");
        }
        finally
        {
            await StopAsync(cancellation, run);
        }

        Assert.AreEqual(1, executor.Events.Count(static item => item == "recover"));
    }

    [TestMethod]
    public async Task FailedRevocationAndEmergencyWfpReplaceStopsCoreAndHelpersWithoutPublishingRelaxation()
    {
        var executor = new RecordingExecutor();
        var facts = new RecordingFactsSource(executor, includeMobile: false);
        var notifications = new RecordingNotifications(executor.Events);
        var coordinator = new ProtectionCoordinator(
            facts,
            executor,
            notifications,
            PolicySettings.Default);
        using var cancellation = new CancellationTokenSource();
        var run = coordinator.RunAsync(cancellation.Token);
        try
        {
            _ = await notifications.Statuses.Reader.ReadAsync(cancellation.Token);
            var blocked = await coordinator.StartProtectionAsync(cancellation.Token);
            var authorized = await coordinator.ApplyPolicyCommandAsync(
                PolicyCommand.ForOutage(
                    PolicyCommandKind.AuthorizeCampusForCurrentOutage,
                    blocked.ActiveOutageId.GetValueOrDefault()),
                cancellation.Token);
            Assert.AreEqual(ProtectionState.CampusOverride, authorized.State);

            executor.ThrowOn = PolicyActionKind.TightenSensitiveTraffic;
            executor.ThrowOnEmergencyReason = "coordinator.unhandled-failure";
            await Assert.ThrowsExactlyAsync<ProtectionCoordinatorException>(async () =>
                await coordinator.ApplyPolicyCommandAsync(
                    PolicyCommand.ForOutage(
                        PolicyCommandKind.RevokeCampusOverride,
                        authorized.ActiveOutageId.GetValueOrDefault()),
                    cancellation.Token));

            var events = executor.Events.ToArray();
            var failedGeneration = events
                .Where(static value => value.EndsWith(
                    $":{PolicyActionKind.TightenSensitiveTraffic}",
                    StringComparison.Ordinal))
                .Select(static value => value.Split(':')[0])
                .Last();
            CollectionAssert.Contains(
                events,
                "emergency-stop:core:coordinator.unhandled-failure");
            CollectionAssert.Contains(
                events,
                "emergency-stop:helpers:coordinator.unhandled-failure");
            Assert.IsFalse(events.Any(value =>
                value == $"{failedGeneration}:{PolicyActionKind.RelaxCampusOverridePaths}"
                || value == $"{failedGeneration}:publish"));
        }
        finally
        {
            await StopAsync(cancellation, run);
        }
    }

    [TestMethod]
    public async Task StructuralVerificationFailureEmergencyTightensBeforeRelaxOrNotification()
    {
        var executor = new RecordingExecutor
        {
            ThrowOn = PolicyActionKind.VerifyBoundEgress,
        };
        var facts = new RecordingFactsSource(executor, includeMobile: false);
        var notifications = new RecordingNotifications(executor.Events);
        var coordinator = new ProtectionCoordinator(
            facts,
            executor,
            notifications,
            PolicySettings.Default);
        using var cancellation = new CancellationTokenSource();
        var run = coordinator.RunAsync(cancellation.Token);
        try
        {
            _ = await notifications.Statuses.Reader.ReadAsync(cancellation.Token);

            await Assert.ThrowsExactlyAsync<ProtectionCoordinatorException>(async () =>
            {
                _ = await coordinator.StartProtectionAsync(cancellation.Token);
            });

            var events = executor.Events.ToArray();
            var failedGeneration = events
                .Where(static value => value.EndsWith(
                    $":{PolicyActionKind.VerifyBoundEgress}",
                    StringComparison.Ordinal))
                .Select(static value => value.Split(':')[0])
                .Single();
            Assert.IsTrue(events.Any(static value => value.StartsWith(
                "emergency:",
                StringComparison.Ordinal)));
            Assert.IsFalse(events.Any(value => value.StartsWith(
                $"{failedGeneration}:{PolicyActionKind.RelaxVerifiedPaths}",
                StringComparison.Ordinal)));
            Assert.IsFalse(events.Any(value => value == $"{failedGeneration}:prompt"));
            Assert.IsFalse(events.Any(value => value == $"{failedGeneration}:publish"));
            Assert.AreEqual(0, notifications.PromptCount);
        }
        finally
        {
            await StopAsync(cancellation, run);
        }
    }

    [TestMethod]
    public async Task NetworkChangeEmergencyIsSerializedBeforeFreshCapture()
    {
        var executor = new RecordingExecutor();
        var facts = new RecordingFactsSource(executor, includeMobile: true);
        var notifications = new RecordingNotifications(executor.Events);
        var coordinator = new ProtectionCoordinator(
            facts,
            executor,
            notifications,
            PolicySettings.Default);
        using var cancellation = new CancellationTokenSource();
        var run = coordinator.RunAsync(cancellation.Token);
        try
        {
            _ = await notifications.Statuses.Reader.ReadAsync(cancellation.Token);
            _ = await coordinator.StartProtectionAsync(cancellation.Token);
            executor.BlockOn = PolicyActionKind.ConfigureTrafficMatrix;
            coordinator.QueueRuntimeReconciliation();
            _ = await executor.BlockedActionEntered.Task.WaitAsync(cancellation.Token);

            // This ordinary observation is deliberately queued first. Epoch
            // invalidation must still force emergency tightening ahead of its
            // capture even though NetworkChanged is later in the FIFO.
            coordinator.QueueObservation();
            var networkChanges = Enumerable.Range(0, 3)
                .Select(_ => coordinator.ProcessNetworkChangeAsync(
                    cancellation.Token).AsTask())
                .ToArray();
            await Task.Yield();
            Assert.IsTrue(networkChanges.All(static task => !task.IsCompleted));
            Assert.IsFalse(executor.Events.Any(static value => value.Contains(
                "network.topology-changing",
                StringComparison.Ordinal)));

            executor.ReleaseBlockedAction.TrySetResult(true);
            _ = await Task.WhenAll(networkChanges);

            var events = executor.Events.ToArray();
            var blockedGeneration = executor.BlockedGeneration.GetValueOrDefault();
            Assert.IsGreaterThan(0, blockedGeneration);
            Assert.IsFalse(events.Any(value =>
                value == $"g{blockedGeneration}:{PolicyActionKind.RelaxVerifiedPaths}"
                || value == $"g{blockedGeneration}:{PolicyActionKind.RelaxCampusOverridePaths}"
                || value == $"g{blockedGeneration}:{PolicyActionKind.RemoveSessionGuards}"),
                $"The superseded generation reached a permissive action: {string.Join(",", events)}");
            var emergencyIndex = Array.FindIndex(events, static value => value.Contains(
                "network.topology-changing",
                StringComparison.Ordinal));
            var captureIndex = Array.FindIndex(
                events,
                emergencyIndex + 1,
                static value => value.StartsWith("capture:", StringComparison.Ordinal));
            Assert.IsGreaterThanOrEqualTo(0, emergencyIndex);
            Assert.IsGreaterThan(emergencyIndex, captureIndex);
            var emergencyGeneration = long.Parse(
                events[emergencyIndex].Split(':')[1],
                System.Globalization.CultureInfo.InvariantCulture);
            var captureGeneration = long.Parse(
                events[captureIndex].Split(':')[1],
                System.Globalization.CultureInfo.InvariantCulture);
            Assert.IsGreaterThan(emergencyGeneration, captureGeneration);
            Assert.IsFalse(executor.EmergencyObservedDuringAction);
            Assert.IsFalse(run.IsCompleted);
        }
        finally
        {
            executor.ReleaseBlockedAction.TrySetResult(true);
            await StopAsync(cancellation, run);
        }
    }

    [TestMethod]
    public async Task NetworkEpochChangeRejectsInFlightRelaxCommitAndReaderConverges()
    {
        var executor = new RecordingExecutor();
        var facts = new RecordingFactsSource(executor, includeMobile: true);
        var notifications = new RecordingNotifications(executor.Events);
        var coordinator = new ProtectionCoordinator(
            facts,
            executor,
            notifications,
            PolicySettings.Default);
        using var cancellation = new CancellationTokenSource();
        var run = coordinator.RunAsync(cancellation.Token);
        try
        {
            _ = await notifications.Statuses.Reader.ReadAsync(cancellation.Token);
            _ = await coordinator.StartProtectionAsync(cancellation.Token);
            executor.BlockOn = PolicyActionKind.RelaxVerifiedPaths;
            executor.CommitGuardCheckOn = PolicyActionKind.RelaxVerifiedPaths;
            coordinator.QueueObservation();
            _ = await executor.BlockedActionEntered.Task.WaitAsync(cancellation.Token);

            var blockedGeneration = executor.BlockedGeneration.GetValueOrDefault();
            Assert.IsGreaterThan(0, blockedGeneration);
            var networkChange = coordinator.ProcessNetworkChangeAsync(
                cancellation.Token).AsTask();
            await Task.Yield();
            Assert.IsFalse(networkChange.IsCompleted);

            executor.ReleaseBlockedAction.TrySetResult(true);
            var converged = await networkChange;

            var events = executor.Events.ToArray();
            Assert.IsTrue(events.Contains(
                $"g{blockedGeneration}:{PolicyActionKind.RelaxVerifiedPaths}"));
            Assert.IsFalse(events.Contains(
                $"g{blockedGeneration}:commit:{PolicyActionKind.RelaxVerifiedPaths}"),
                $"The stale WFP transaction reached commit: {string.Join(",", events)}");
            Assert.IsFalse(events.Contains($"g{blockedGeneration}:publish"));
            Assert.IsGreaterThan(blockedGeneration, converged.Generation);
            Assert.IsTrue(events.Contains(
                $"g{converged.Generation}:commit:{PolicyActionKind.RelaxVerifiedPaths}"));
            Assert.IsFalse(run.IsCompleted);
        }
        finally
        {
            executor.ReleaseBlockedAction.TrySetResult(true);
            await StopAsync(cancellation, run);
        }
    }

    [TestMethod]
    public async Task NetworkEpochChangeRejectsInFlightGuardRemovalCommit()
    {
        var executor = new RecordingExecutor();
        var facts = new RecordingFactsSource(executor, includeMobile: true);
        var notifications = new RecordingNotifications(executor.Events);
        var coordinator = new ProtectionCoordinator(
            facts,
            executor,
            notifications,
            PolicySettings.Default);
        using var cancellation = new CancellationTokenSource();
        var run = coordinator.RunAsync(cancellation.Token);
        try
        {
            _ = await notifications.Statuses.Reader.ReadAsync(cancellation.Token);
            _ = await coordinator.StartProtectionAsync(cancellation.Token);
            coordinator.QueueObservation();
            _ = await ReadStateAsync(
                notifications.Statuses.Reader,
                ProtectionState.Protected,
                cancellation.Token);

            executor.BlockOn = PolicyActionKind.RemoveSessionGuards;
            executor.CommitGuardCheckOn = PolicyActionKind.RemoveSessionGuards;
            var exit = coordinator.ExitAndRestoreAsync(cancellation.Token).AsTask();
            _ = await executor.BlockedActionEntered.Task.WaitAsync(cancellation.Token);

            var blockedGeneration = executor.BlockedGeneration.GetValueOrDefault();
            Assert.IsGreaterThan(0, blockedGeneration);
            var networkChange = coordinator.ProcessNetworkChangeAsync(
                cancellation.Token).AsTask();
            executor.ReleaseBlockedAction.TrySetResult(true);

            var converged = await networkChange;
            var restored = await exit;
            var events = executor.Events.ToArray();
            Assert.IsFalse(events.Contains(
                $"g{blockedGeneration}:commit:{PolicyActionKind.RemoveSessionGuards}"),
                $"The stale guard removal reached commit: {string.Join(",", events)}");
            Assert.IsGreaterThan(blockedGeneration, converged.Generation);
            Assert.IsTrue(events.Contains(
                $"g{converged.Generation}:commit:{PolicyActionKind.RemoveSessionGuards}"));
            Assert.AreEqual(ProtectionState.Idle, restored.State);
            Assert.IsFalse(run.IsCompleted);
        }
        finally
        {
            executor.ReleaseBlockedAction.TrySetResult(true);
            await StopAsync(cancellation, run);
        }
    }

    [TestMethod]
    public async Task NetworkChangeEmergencyFailurePropagatesWithoutFreshCapture()
    {
        var executor = new RecordingExecutor();
        var facts = new RecordingFactsSource(executor, includeMobile: true);
        var notifications = new RecordingNotifications(executor.Events);
        var coordinator = new ProtectionCoordinator(
            facts,
            executor,
            notifications,
            PolicySettings.Default);
        using var cancellation = new CancellationTokenSource();
        var run = coordinator.RunAsync(cancellation.Token);
        try
        {
            _ = await notifications.Statuses.Reader.ReadAsync(cancellation.Token);
            _ = await coordinator.StartProtectionAsync(cancellation.Token);
            executor.ThrowOnEmergencyReason = "network.topology-changing";

            await Assert.ThrowsExactlyAsync<ProtectionCoordinatorException>(async () =>
            {
                _ = await coordinator.ProcessNetworkChangeAsync(cancellation.Token);
            });

            var events = executor.Events.ToArray();
            var failedEmergencyIndex = Array.FindIndex(events, static value => value.EndsWith(
                ":network.topology-changing",
                StringComparison.Ordinal));
            Assert.IsGreaterThanOrEqualTo(0, failedEmergencyIndex);
            Assert.IsFalse(events
                .Skip(failedEmergencyIndex + 1)
                .Any(static value => value.StartsWith("capture:", StringComparison.Ordinal)));
        }
        finally
        {
            await StopAsync(cancellation, run);
        }
    }

    [TestMethod]
    public async Task SuspendEpochPreventsInFlightSnapshotFromReachingRelax()
    {
        var executor = new RecordingExecutor();
        var facts = new RecordingFactsSource(executor, includeMobile: true);
        var notifications = new RecordingNotifications(executor.Events);
        var coordinator = new ProtectionCoordinator(
            facts,
            executor,
            notifications,
            PolicySettings.Default);
        using var cancellation = new CancellationTokenSource();
        var run = coordinator.RunAsync(cancellation.Token);
        try
        {
            _ = await notifications.Statuses.Reader.ReadAsync(cancellation.Token);
            _ = await coordinator.StartProtectionAsync(cancellation.Token);
            executor.BlockOn = PolicyActionKind.ConfigureTrafficMatrix;
            coordinator.QueueRuntimeReconciliation();
            _ = await executor.BlockedActionEntered.Task.WaitAsync(cancellation.Token);

            var suspend = coordinator.ProcessSystemSuspendAsync(cancellation.Token).AsTask();
            await Task.Yield();
            Assert.IsFalse(suspend.IsCompleted);
            Assert.IsFalse(executor.Events.Any(static value => value.EndsWith(
                ":system.suspending",
                StringComparison.Ordinal)));

            executor.ReleaseBlockedAction.TrySetResult(true);
            await suspend;

            var events = executor.Events.ToArray();
            var blockedGeneration = executor.BlockedGeneration.GetValueOrDefault();
            Assert.IsGreaterThan(0, blockedGeneration);
            Assert.IsFalse(events.Any(value =>
                value == $"g{blockedGeneration}:{PolicyActionKind.RelaxVerifiedPaths}"
                || value == $"g{blockedGeneration}:{PolicyActionKind.RelaxCampusOverridePaths}"
                || value == $"g{blockedGeneration}:{PolicyActionKind.RemoveSessionGuards}"),
                $"The suspended generation reached a permissive action: {string.Join(",", events)}");
            var emergencyIndex = Array.FindIndex(events, static value => value.EndsWith(
                ":system.suspending",
                StringComparison.Ordinal));
            Assert.IsGreaterThanOrEqualTo(0, emergencyIndex);
            Assert.IsFalse(events
                .Skip(emergencyIndex + 1)
                .Any(static value => value.StartsWith("capture:", StringComparison.Ordinal)));
            Assert.IsFalse(executor.EmergencyObservedDuringAction);
            Assert.IsFalse(run.IsCompleted);

            await coordinator.ProcessSystemResumeAsync(cancellation.Token);
            var resumed = await ReadStateAsync(
                notifications.Statuses.Reader,
                ProtectionState.Protected,
                cancellation.Token);
            Assert.IsGreaterThan(blockedGeneration, resumed.Generation);
            Assert.IsFalse(run.IsCompleted);
        }
        finally
        {
            executor.ReleaseBlockedAction.TrySetResult(true);
            await StopAsync(cancellation, run);
        }
    }

    [TestMethod]
    public async Task UnexpectedActionCancellationFailsCommandButKeepsSingleReaderAlive()
    {
        var executor = new RecordingExecutor();
        var facts = new RecordingFactsSource(executor, includeMobile: true);
        var notifications = new RecordingNotifications(executor.Events);
        var coordinator = new ProtectionCoordinator(
            facts,
            executor,
            notifications,
            PolicySettings.Default);
        using var cancellation = new CancellationTokenSource();
        var run = coordinator.RunAsync(cancellation.Token);
        try
        {
            _ = await notifications.Statuses.Reader.ReadAsync(cancellation.Token);
            executor.ThrowOperationCanceledOn = PolicyActionKind.ConfigureTrafficMatrix;

            await Assert.ThrowsExactlyAsync<ProtectionCoordinatorException>(async () =>
            {
                _ = await coordinator.StartProtectionAsync(cancellation.Token);
            });

            Assert.IsFalse(run.IsCompleted);
            Assert.IsTrue(executor.Events.Any(static value => value.StartsWith(
                "emergency:",
                StringComparison.Ordinal)));

            var recovered = await coordinator.StartProtectionAsync(cancellation.Token);
            Assert.IsTrue(recovered.Accepted);
            Assert.IsFalse(run.IsCompleted);
        }
        finally
        {
            await StopAsync(cancellation, run);
        }
    }

    [TestMethod]
    public async Task ExitAcknowledgesOnlyAfterRecoveryReachesBaselineState()
    {
        var executor = new RecordingExecutor();
        var facts = new RecordingFactsSource(executor, includeMobile: true);
        var notifications = new RecordingNotifications(executor.Events);
        var coordinator = new ProtectionCoordinator(
            facts,
            executor,
            notifications,
            PolicySettings.Default);
        using var cancellation = new CancellationTokenSource();
        var run = coordinator.RunAsync(cancellation.Token);
        try
        {
            _ = await notifications.Statuses.Reader.ReadAsync(cancellation.Token);
            _ = await coordinator.StartProtectionAsync(cancellation.Token);
            coordinator.QueueObservation();
            _ = await ReadStateAsync(
                notifications.Statuses.Reader,
                ProtectionState.Protected,
                cancellation.Token);

            var result = await coordinator.ExitAndRestoreAsync(cancellation.Token);

            Assert.AreEqual(ProtectionState.Idle, result.State);
            Assert.IsFalse(coordinator.ProtectionSessionRequested);
            var events = executor.Events.ToArray();
            var restoreIndex = Array.FindIndex(
                events,
                value => value.EndsWith(":RestoreBaseline", StringComparison.Ordinal));
            var removeIndex = Array.FindLastIndex(
                events,
                value => value.EndsWith(":RemoveSessionGuards", StringComparison.Ordinal));
            Assert.IsGreaterThanOrEqualTo(
                lowerBound: 0,
                value: restoreIndex,
                message: $"RestoreBaseline was absent: {string.Join(",", events)}");
            Assert.IsGreaterThan(
                lowerBound: restoreIndex,
                value: removeIndex,
                message: $"Expected guard removal after baseline restore: {string.Join(",", events)}");
        }
        finally
        {
            await StopAsync(cancellation, run);
        }
    }

    private static async ValueTask<PolicySnapshot> ReadStateAsync(
        ChannelReader<PolicySnapshot> reader,
        ProtectionState expected,
        CancellationToken cancellationToken)
    {
        while (true)
        {
            var snapshot = await reader.ReadAsync(cancellationToken);
            if (snapshot.State == expected)
            {
                return snapshot;
            }
        }
    }

    private static void AssertOrdered(
        ConcurrentQueue<string> events,
        long generation,
        params string[] expectedSuffixes)
    {
        var generationEvents = events
            .Where(value => value.StartsWith($"g{generation}:", StringComparison.Ordinal))
            .ToArray();
        var previous = -1;
        foreach (var suffix in expectedSuffixes)
        {
            var expected = $"g{generation}:{suffix}";
            var index = Array.IndexOf(generationEvents, expected);
            Assert.IsGreaterThan(
                lowerBound: previous,
                value: index,
                message: $"Expected ordered event '{expected}', got: {string.Join(",", generationEvents)}");
            previous = index;
        }
    }

    private static async Task StopAsync(
        CancellationTokenSource cancellation,
        Task run)
    {
        cancellation.Cancel();
        try
        {
            await run;
        }
        catch (OperationCanceledException)
        {
        }
    }

    private sealed class RecordingExecutor : IProtectionActionExecutor
    {
        private int _actionInProgress;

        public ConcurrentQueue<string> Events { get; } = new();

        public PolicyActionKind? ThrowOn { get; set; }

        public PolicyActionKind? BlockOn { get; set; }

        public PolicyActionKind? CommitGuardCheckOn { get; set; }

        public PolicyActionKind? ThrowOperationCanceledOn { get; set; }

        public string? ThrowOnEmergencyReason { get; set; }

        public TaskCompletionSource<bool> BlockedActionEntered { get; } = new(
            TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource<bool> ReleaseBlockedAction { get; } = new(
            TaskCreationOptions.RunContinuationsAsynchronously);

        public bool EmergencyObservedDuringAction { get; private set; }

        public long? BlockedGeneration { get; private set; }

        public RecoveryStatus RecoveryStatus { get; private set; } = RecoveryStatus.Completed;

        public ValueTask RecoverUnfinishedSessionAsync(CancellationToken cancellationToken)
        {
            Events.Enqueue("recover");
            return ValueTask.CompletedTask;
        }

        public async ValueTask ExecuteAsync(
            PolicySnapshot snapshot,
            PolicyAction action,
            WfpTransactionCommitGuard commitGuard,
            CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _actionInProgress);
            try
            {
                Events.Enqueue($"g{snapshot.Generation}:{action.Kind}");
                if (action.Kind == ThrowOn)
                {
                    throw new InvalidOperationException("injected-action-failure");
                }

                if (action.Kind == ThrowOperationCanceledOn)
                {
                    ThrowOperationCanceledOn = null;
                    throw new OperationCanceledException(
                        "injected-unexpected-action-cancellation");
                }

                if (action.Kind == BlockOn)
                {
                    BlockOn = null;
                    BlockedGeneration = snapshot.Generation;
                    BlockedActionEntered.TrySetResult(true);
                    _ = await ReleaseBlockedAction.Task.WaitAsync(cancellationToken)
                        .ConfigureAwait(false);
                }

                if (action.Kind == CommitGuardCheckOn)
                {
                    commitGuard.ThrowIfCommitRejected();
                    Events.Enqueue($"g{snapshot.Generation}:commit:{action.Kind}");
                }

                if (action.Kind == PolicyActionKind.TightenSensitiveTraffic)
                {
                    RecoveryStatus = RecoveryStatus.Required;
                }
                else if (action.Kind == PolicyActionKind.BeginRecovery)
                {
                    RecoveryStatus = RecoveryStatus.InProgress;
                }
                else if (action.Kind == PolicyActionKind.RestoreBaseline)
                {
                    RecoveryStatus = RecoveryStatus.Completed;
                }
            }
            finally
            {
                Interlocked.Decrement(ref _actionInProgress);
            }
        }

        public ValueTask EmergencyTightenAsync(
            long generation,
            string reasonCode,
            CancellationToken cancellationToken)
        {
            if (Volatile.Read(ref _actionInProgress) != 0)
            {
                EmergencyObservedDuringAction = true;
            }

            Events.Enqueue($"emergency:{generation}:{reasonCode}");
            if (string.Equals(
                    reasonCode,
                    ThrowOnEmergencyReason,
                    StringComparison.Ordinal))
            {
                throw new InvalidOperationException("injected-emergency-failure");
            }

            return ValueTask.CompletedTask;
        }

        public ValueTask EmergencyStopManagedTrafficAsync(
            string reasonCode,
            CancellationToken cancellationToken)
        {
            Events.Enqueue($"emergency-stop:core:{reasonCode}");
            Events.Enqueue($"emergency-stop:helpers:{reasonCode}");
            return ValueTask.CompletedTask;
        }
    }

    private sealed class RecordingFactsSource(
        RecordingExecutor executor,
        bool includeMobile) : IProtectionFactsSource
    {
        public ValueTask<ProtectionFacts> CaptureAsync(
            long generation,
            bool protectionSessionRequested,
            CancellationToken cancellationToken)
        {
            executor.Events.Enqueue($"capture:{generation}");
            var interfaces = includeMobile
                ? new[] { CreateCampus(), CreateMobile() }
                : new[] { CreateCampus() };
            return ValueTask.FromResult(new ProtectionFacts(
                generation,
                DateTimeOffset.UtcNow,
                protectionSessionRequested,
                executor.RecoveryStatus,
                SafetyComponentsVerified: true,
                RequiresArming: false,
                V2rayNRuntimeStatus.Ready,
                ProxyNodeHealth.Healthy,
                new NetworkFactsSnapshot(interfaces.ToImmutableArray()),
                ImmutableArray<PolicyConflict>.Empty,
                RuntimeFingerprint: "recording-runtime"));
        }

        private static InterfaceFacts CreateCampus() => CreateInterface(
            1,
            NetworkMediaType.Ethernet,
            ssid: null,
            campusProbe: HealthStatus.Healthy,
            publicHealth: HealthStatus.Healthy,
            metric: 10);

        private static InterfaceFacts CreateMobile() => CreateInterface(
            2,
            NetworkMediaType.WiFi,
            "phone-hotspot",
            HealthStatus.Unhealthy,
            HealthStatus.Healthy,
            metric: 20);

        private static InterfaceFacts CreateInterface(
            int id,
            NetworkMediaType mediaType,
            string? ssid,
            HealthStatus campusProbe,
            HealthStatus publicHealth,
            uint metric)
        {
            var bytes = new byte[16];
            BitConverter.GetBytes(id).CopyTo(bytes, 0);
            var timestamp = DateTimeOffset.UtcNow;
            return new InterfaceFacts(
                new InterfaceSnapshot(
                    new NetworkInterfaceId(new Guid(bytes), (ulong)id, (uint)id, (uint)(id + 100)),
                    $"interface-{id}",
                    $"adapter-{id}",
                    mediaType,
                    InterfaceOperationalStatus.Up,
                    ssid,
                    [],
                    [],
                    [],
                    [],
                    [],
                    [],
                    HasDefaultRoute: true,
                    metric,
                    NetworkProfileKind.Public,
                    IsTunInterface: false,
                    IsExpectedV2rayNTun: false,
                    IsVpnInterface: false,
                    RememberedInterfaceRole.None,
                    MatchesRememberedCampusFingerprint: false,
                    MatchesRememberedMobileFingerprint: false,
                    Fingerprint: null,
                    timestamp),
                new InterfaceHealthFacts(
                    HealthStatus.Healthy,
                    campusProbe,
                    publicHealth,
                    timestamp));
        }
    }

    private sealed class RecordingNotifications(ConcurrentQueue<string> events) :
        IPolicyNotificationSink
    {
        private int _promptCount;

        public Channel<PolicySnapshot> Statuses { get; } = Channel.CreateUnbounded<PolicySnapshot>();

        public int PromptCount => Volatile.Read(ref _promptCount);

        public ValueTask PublishStatusAsync(
            PolicySnapshot snapshot,
            CancellationToken cancellationToken)
        {
            events.Enqueue($"g{snapshot.Generation}:publish");
            return Statuses.Writer.WriteAsync(snapshot, cancellationToken);
        }

        public ValueTask PublishPromptRequiredAsync(
            PolicySnapshot snapshot,
            CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _promptCount);
            events.Enqueue($"g{snapshot.Generation}:prompt");
            return ValueTask.CompletedTask;
        }

        public ValueTask PublishUnknownInterfacePromptAsync(
            PolicySnapshot snapshot,
            CancellationToken cancellationToken)
        {
            events.Enqueue($"g{snapshot.Generation}:unknown-prompt");
            return ValueTask.CompletedTask;
        }

        public ValueTask PublishFailureAsync(
            long generation,
            string reasonCode,
            CancellationToken cancellationToken)
        {
            events.Enqueue($"g{generation}:failure:{reasonCode}");
            return ValueTask.CompletedTask;
        }
    }
}
