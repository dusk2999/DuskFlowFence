using System.IO.Pipes;
using System.Runtime.Versioning;
using DuskFlowFence.Ipc;

namespace DuskFlowFence.Service.Runtime;

public sealed class FailClosedClientApplicationIdentityVerifier(string reasonCode) :
    IClientApplicationIdentityVerifier
{
    private readonly string _reasonCode = string.IsNullOrWhiteSpace(reasonCode)
        ? throw new ArgumentException("An identity failure reason is required.", nameof(reasonCode))
        : reasonCode;

    public ValueTask<ClientApplicationIdentityResult> VerifyAsync(
        int processId,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(new ClientApplicationIdentityResult(
            Verified: false,
            _reasonCode,
            ExecutablePath: null));
    }
}

[SupportedOSPlatform("windows")]
public sealed partial class WindowsServiceIpcHost
{
    private readonly IInteractiveUserSessionResolver _sessionResolver;
    private readonly IClientApplicationIdentityVerifier _identityVerifier;
    private readonly ServiceIpcConnection _connection;
    private readonly IServiceReadinessPublisher _readinessPublisher;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<WindowsServiceIpcHost> _logger;

    public WindowsServiceIpcHost(
        IInteractiveUserSessionResolver sessionResolver,
        IClientApplicationIdentityVerifier identityVerifier,
        ServiceIpcConnection connection,
        IServiceReadinessPublisher readinessPublisher,
        TimeProvider timeProvider,
        ILogger<WindowsServiceIpcHost> logger)
    {
        _sessionResolver = sessionResolver
            ?? throw new ArgumentNullException(nameof(sessionResolver));
        _identityVerifier = identityVerifier
            ?? throw new ArgumentNullException(nameof(identityVerifier));
        _connection = connection ?? throw new ArgumentNullException(nameof(connection));
        _readinessPublisher = readinessPublisher
            ?? throw new ArgumentNullException(nameof(readinessPublisher));
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                var interactive = _sessionResolver.ResolveActive();
                await AcceptOneAsync(interactive, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (NamedPipeServerOwnershipException exception)
            {
                LogConnectionRejected(_logger, exception.GetType().Name, exception);
                throw;
            }
            catch (Exception exception) when (
                exception is InvalidOperationException
                    or UnauthorizedAccessException
                    or IOException
                    or IpcProtocolException
                    or System.ComponentModel.Win32Exception
                    or System.Security.SecurityException)
            {
                LogConnectionRejected(_logger, exception.GetType().Name, exception);
                await Task.Delay(
                    TimeSpan.FromSeconds(1),
                    _timeProvider,
                    cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private async Task AcceptOneAsync(
        InteractiveUserSession interactive,
        CancellationToken cancellationToken)
    {
        await using var pipe = WindowsNamedPipeSecurity.CreateServer(
            IpcProtocol.PipeName,
            interactive.UserSid);
        _readinessPublisher.PublishIpcReady();
        try
        {
            await pipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
            var actual = WindowsNamedPipeSecurity.GetConnectedClientIdentity(pipe);
            if (actual.WindowsSessionId != interactive.SessionId
                || !string.Equals(
                    actual.UserSid,
                    interactive.UserSid.Value,
                    StringComparison.Ordinal))
            {
                throw new IpcProtocolException(
                    "The pipe client is not the active interactive user.");
            }

            var identity = await _identityVerifier.VerifyAsync(
                actual.ProcessId,
                cancellationToken).ConfigureAwait(false);
            if (!identity.Verified)
            {
                throw new IpcProtocolException(
                    $"The UI process identity was rejected ({identity.ReasonCode}).");
            }

            await _connection.RunAsync(
                pipe,
                actual,
                appIdentityVerified: true,
                identity.ReasonCode,
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _readinessPublisher.ClearIpcReady();
        }
    }

    [LoggerMessage(
        EventId = 2101,
        Level = LogLevel.Warning,
        Message = "IPC connection rejected safely ({FailureType}).")]
    private static partial void LogConnectionRejected(
        ILogger logger,
        string failureType,
        Exception exception);
}
