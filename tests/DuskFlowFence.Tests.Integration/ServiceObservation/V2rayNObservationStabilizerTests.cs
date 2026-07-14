using DuskFlowFence.Domain;
using DuskFlowFence.Service.Runtime;

namespace DuskFlowFence.Tests.Integration.ServiceObservation;

[TestClass]
public sealed class V2rayNObservationStabilizerTests
{
    [TestMethod]
    public async Task SlowManagedReloadSettlesBeforePolicyEvaluation()
    {
        var sequence = new Queue<V2rayNRuntimeObservation>(
        [
            Observation(V2rayNRuntimeStatus.ConfigurationChanging),
            Observation(V2rayNRuntimeStatus.Ready),
        ]);

        var result = await V2rayNObservationStabilizer.WaitForStableAsync(
            Observation(V2rayNRuntimeStatus.ConfigurationChanging),
            _ => ValueTask.FromResult(sequence.Dequeue()),
            TimeProvider.System,
            maximumRetries: 3,
            retryDelay: TimeSpan.Zero,
            CancellationToken.None);

        Assert.AreEqual(V2rayNRuntimeStatus.Ready, result.Status);
        Assert.IsEmpty(sequence);
    }

    [TestMethod]
    public async Task PersistentReloadIsReturnedFailClosedAfterBoundedGracePeriod()
    {
        var calls = 0;

        var result = await V2rayNObservationStabilizer.WaitForStableAsync(
            Observation(V2rayNRuntimeStatus.ConfigurationChanging),
            _ =>
            {
                calls++;
                return ValueTask.FromResult(
                    Observation(V2rayNRuntimeStatus.ConfigurationChanging));
            },
            TimeProvider.System,
            maximumRetries: 3,
            retryDelay: TimeSpan.Zero,
            CancellationToken.None);

        Assert.AreEqual(3, calls);
        Assert.AreEqual(V2rayNRuntimeStatus.ConfigurationChanging, result.Status);
    }

    [TestMethod]
    public async Task TransientTunLossAlsoWaitsForARefreshedInventoryObservation()
    {
        var calls = 0;

        var result = await V2rayNObservationStabilizer.WaitForStableAsync(
            Observation(V2rayNRuntimeStatus.TunDisabled),
            _ =>
            {
                calls++;
                return ValueTask.FromResult(Observation(V2rayNRuntimeStatus.Ready));
            },
            TimeProvider.System,
            maximumRetries: 1,
            retryDelay: TimeSpan.Zero,
            CancellationToken.None);

        Assert.AreEqual(1, calls);
        Assert.AreEqual(V2rayNRuntimeStatus.Ready, result.Status);
    }

    private static V2rayNRuntimeObservation Observation(V2rayNRuntimeStatus status) =>
        new() { Status = status };
}
