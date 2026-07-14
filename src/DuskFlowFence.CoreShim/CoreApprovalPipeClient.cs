using System.IO.Pipes;
using DuskFlowFence.V2rayN.Abstractions.Supervision;

namespace DuskFlowFence.CoreShim;

public sealed class CoreApprovalPipeClient(TimeSpan connectionTimeout) : ICoreLaunchApprovalClient
{
    public async Task<ICoreLaunchApprovalLease> RequestApprovalAsync(
        CoreLaunchRequest request,
        CoreShimSessionSettings session,
        CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(connectionTimeout);
        var client = new NamedPipeClientStream(
            serverName: ".",
            session.PipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            System.Security.Principal.TokenImpersonationLevel.Identification);

        try
        {
            await client.ConnectAsync(timeout.Token).ConfigureAwait(false);
            await CoreApprovalWireCodec.WriteAsync(
                client,
                request,
                session.SessionKey,
                timeout.Token).ConfigureAwait(false);
            var approval = await CoreApprovalWireCodec.ReadAsync<CoreLaunchApproval>(
                client,
                session.SessionKey,
                timeout.Token).ConfigureAwait(false);
            return new PipeCoreLaunchApprovalLease(client, approval);
        }
        catch (OperationCanceledException exception) when (!cancellationToken.IsCancellationRequested)
        {
            await client.DisposeAsync().ConfigureAwait(false);
            throw new CoreSupervisionException("approval_timeout", "The Service did not approve the core before the deadline.", exception);
        }
        catch (IOException exception)
        {
            await client.DisposeAsync().ConfigureAwait(false);
            throw new CoreSupervisionException("approval_pipe_failure", "The authenticated approval pipe failed.", exception);
        }
        catch
        {
            await client.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private sealed class PipeCoreLaunchApprovalLease : ICoreLaunchApprovalLease
    {
        private readonly NamedPipeClientStream _client;
        private readonly CancellationTokenSource _dispose = new();
        private readonly CancellationTokenSource _serviceDisconnected = new();
        private readonly Task _monitor;
        private int _disposed;

        public PipeCoreLaunchApprovalLease(
            NamedPipeClientStream client,
            CoreLaunchApproval approval)
        {
            _client = client;
            Approval = approval;
            _monitor = MonitorServiceAsync();
        }

        public CoreLaunchApproval Approval { get; }

        public CancellationToken ServiceDisconnected => _serviceDisconnected.Token;

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            await _dispose.CancelAsync().ConfigureAwait(false);
            await _client.DisposeAsync().ConfigureAwait(false);
            try
            {
                await _monitor.ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_dispose.IsCancellationRequested)
            {
            }

            _serviceDisconnected.Dispose();
            _dispose.Dispose();
        }

        private async Task MonitorServiceAsync()
        {
            var marker = new byte[1];
            try
            {
                // The protocol sends no more application data. EOF, an I/O
                // failure, or unexpected bytes all mean the authenticated
                // Service lifetime ended.
                _ = await _client.ReadAsync(marker, _dispose.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_dispose.IsCancellationRequested)
            {
                return;
            }
            catch (IOException)
            {
            }
            catch (ObjectDisposedException) when (_dispose.IsCancellationRequested)
            {
                return;
            }

            if (!_dispose.IsCancellationRequested)
            {
                try
                {
                    _serviceDisconnected.Cancel();
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }
    }
}
