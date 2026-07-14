using System.Runtime.ExceptionServices;
using System.Runtime.Versioning;
using System.Security.Principal;

namespace DuskFlowFence.V2rayN.V7.Supervision;

internal interface ICoreShimSessionFileTransactionObserver
{
    ValueTask OnCreatedBeforeAppliedJournalAsync(
        CoreShimSessionFileReceipt receipt,
        CancellationToken cancellationToken);
}

[SupportedOSPlatform("windows")]
public static class CoreShimSessionFileTransaction
{
    public static ValueTask<CoreShimSessionFileReceipt> CreateAsync(
        string shimExecutablePath,
        DuskFlowFence.V2rayN.Abstractions.Supervision.CoreShimSessionSettings settings,
        SecurityIdentifier allowedClientSid,
        PersistCoreShimSessionFileJournalCallback persistJournal,
        CancellationToken cancellationToken = default)
    {
        return CreateAsync(
            shimExecutablePath,
            settings,
            allowedClientSid,
            persistJournal,
            observer: null,
            cancellationToken);
    }

    internal static async ValueTask<CoreShimSessionFileReceipt> CreateAsync(
        string shimExecutablePath,
        DuskFlowFence.V2rayN.Abstractions.Supervision.CoreShimSessionSettings settings,
        SecurityIdentifier allowedClientSid,
        PersistCoreShimSessionFileJournalCallback persistJournal,
        ICoreShimSessionFileTransactionObserver? observer,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(allowedClientSid);
        ArgumentNullException.ThrowIfNull(persistJournal);

        var preparation = CoreShimSessionFileWriter.Prepare(
            shimExecutablePath,
            settings);
        var prepared = new CoreShimSessionFileJournalRecord(
            preparation.Path,
            preparation.ExpectedSha256,
            AppliedSha256: null,
            preparation.Generation,
            CoreShimSessionFileJournalStage.Prepared);
        await persistJournal(prepared, cancellationToken).ConfigureAwait(false);

        var receipt = await CoreShimSessionFileWriter.CreateAsync(
            preparation,
            settings,
            allowedClientSid,
            cancellationToken).ConfigureAwait(false);

        // The observer is an internal crash-injection seam. It intentionally runs
        // outside append-failure compensation so a test can model abrupt process
        // death after the atomic file move and before the Applied journal append.
        if (observer is not null)
        {
            await observer.OnCreatedBeforeAppliedJournalAsync(
                receipt,
                cancellationToken).ConfigureAwait(false);
        }

        try
        {
            await persistJournal(
                new CoreShimSessionFileJournalRecord(
                    receipt.Path,
                    preparation.ExpectedSha256,
                    receipt.AppliedSha256,
                    receipt.Generation,
                    CoreShimSessionFileJournalStage.Applied),
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception appendException) when (appendException is not
            (OutOfMemoryException or StackOverflowException))
        {
            try
            {
                var compensation = await CoreShimSessionFileWriter.RestoreAsync(
                    receipt,
                    CancellationToken.None).ConfigureAwait(false);
                if (compensation == CoreShimSessionFileRestoreStatus.ExternalModificationConflict)
                {
                    throw new CoreBinarySwapConflictException(
                        "The CoreShim session file changed while compensating a failed Applied journal append.");
                }
            }
            catch (Exception compensationException) when (!ReferenceEquals(
                compensationException,
                appendException))
            {
                throw new AggregateException(
                    "The Applied CoreShim session journal append and its hash-verified compensation both failed.",
                    appendException,
                    compensationException);
            }

            ExceptionDispatchInfo.Capture(appendException).Throw();
            throw;
        }

        return receipt;
    }
}
