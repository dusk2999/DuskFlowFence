using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Security.Cryptography;
using DuskFlowFence.Configuration;
using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;

namespace DuskFlowFence.App.Core;

public sealed class NamedPipeProtectionServiceClient : IProtectionServiceClient
{
    private static readonly TimeSpan HeartbeatPeriod =
        IpcLeasePolicy.HeartbeatInterval;
    private static readonly TimeSpan CommandTimeout = TimeSpan.FromSeconds(15);
    private readonly IClientProcessIdentitySource _identitySource;
    private readonly IServicePipeServerIdentityVerifier _serverIdentityVerifier;
    private readonly string _pipeName;
    private readonly SemaphoreSlim _connectionGate = new(1, 1);
    private readonly SemaphoreSlim _writeGate = new(1, 1);
    private readonly object _stateGate = new();
    private readonly ConcurrentDictionary<Guid, TaskCompletionSource<CommandResult>> _pending = new();
    private NamedPipeClientStream? _pipe;
    private CancellationTokenSource? _sessionCancellation;
    private StatusSnapshotSigner? _signer;
    private ServiceSession? _session;
    private Task? _readerTask;
    private Task? _heartbeatTask;
    private ServiceConnectionState _connectionState;
    private StatusSnapshot? _lastVerifiedStatus;
    private Guid _serviceInstanceId;
    private long _commandSequence;
    private long _statusSequence;
    private bool _disposed;

    public NamedPipeProtectionServiceClient(
        IClientProcessIdentitySource identitySource,
        IServicePipeServerIdentityVerifier serverIdentityVerifier,
        string pipeName = IpcProtocol.PipeName)
    {
        _identitySource = identitySource
            ?? throw new ArgumentNullException(nameof(identitySource));
        _serverIdentityVerifier = serverIdentityVerifier
            ?? throw new ArgumentNullException(nameof(serverIdentityVerifier));
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);
        _pipeName = pipeName;
    }

    public event EventHandler<ServiceConnectionChanged>? ConnectionChanged;

    public event EventHandler<VerifiedStatusReceived>? StatusReceived;

    public event EventHandler<VerifiedStatusReceived>? PromptRequested;

    public ServiceConnectionState ConnectionState
    {
        get
        {
            lock (_stateGate)
            {
                return _connectionState;
            }
        }
    }

    public StatusSnapshot? LastVerifiedStatus
    {
        get
        {
            lock (_stateGate)
            {
                return _lastVerifiedStatus;
            }
        }
    }

    public async ValueTask ConnectAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        await _connectionGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (ConnectionState == ServiceConnectionState.Connected)
            {
                return;
            }

            await CloseSessionAsync().ConfigureAwait(false);
            PublishConnection(
                ServiceConnectionState.Connecting,
                "ipc.connecting",
                "正在连接本机保护服务…");

            var pipe = new NamedPipeClientStream(
                ".",
                _pipeName,
                PipeDirection.InOut,
                PipeOptions.Asynchronous);
            try
            {
                await pipe.ConnectAsync(cancellationToken).ConfigureAwait(false);
                var serverIdentity = await _serverIdentityVerifier.VerifyAsync(
                    pipe,
                    cancellationToken).ConfigureAwait(false);
                if (!serverIdentity.Verified)
                {
                    var reasonCode = string.IsNullOrWhiteSpace(serverIdentity.ReasonCode)
                        ? "ipc.server-identity.rejected"
                        : serverIdentity.ReasonCode;
                    throw new ServiceTrustException(
                        reasonCode,
                        "连接目标不是可信的本机 DuskFlowFence 服务，已拒绝握手。");
                }

                var identity = _identitySource.GetCurrent();
                var challenge = IpcHandshake.CreateChallenge();
                var clientHello = new ClientHello(
                    IpcProtocol.CurrentVersion,
                    IpcProtocol.CurrentVersion,
                    identity.AppVersion,
                    identity.ProcessId,
                    identity.WindowsSessionId,
                    identity.UserSid,
                    challenge);
                var helloValidation = IpcHandshake.Validate(clientHello);
                if (!helloValidation.IsAccepted)
                {
                    throw new ServiceTrustException(
                        "ipc.client-identity.invalid",
                        $"客户端身份无效：{helloValidation.Code}");
                }

                await IpcFraming.WriteAsync(pipe, clientHello, cancellationToken)
                    .ConfigureAwait(false);
                var serviceHello = await IpcFraming.ReadAsync<ServiceHello>(
                    pipe,
                    cancellationToken).ConfigureAwait(false);
                var signingKey = ValidateServiceHello(serviceHello, challenge);

                var sessionCancellation = new CancellationTokenSource();
                lock (_stateGate)
                {
                    _pipe = pipe;
                    _session = new ServiceSession(
                        serviceHello.LeaseId,
                        serviceHello.SessionNonce);
                    _signer = new StatusSnapshotSigner(signingKey);
                    _sessionCancellation = sessionCancellation;
                    _commandSequence = 0;
                    _statusSequence = 0;
                    _serviceInstanceId = Guid.Empty;
                    _lastVerifiedStatus = null;
                }

                CryptographicOperations.ZeroMemory(signingKey);
                pipe = null!;
                PublishConnection(
                    ServiceConnectionState.Connected,
                    "ipc.connected",
                    "已连接并验证本机保护服务。");
                _readerTask = Task.Run(
                    () => ReadMessagesAsync(sessionCancellation.Token),
                    CancellationToken.None);
                _heartbeatTask = Task.Run(
                    () => SendHeartbeatsAsync(sessionCancellation.Token),
                    CancellationToken.None);
            }
            catch (ServiceTrustException exception)
            {
                pipe?.Dispose();
                PublishConnection(
                    ServiceConnectionState.Untrusted,
                    exception.ReasonCode,
                    exception.Message);
                throw;
            }
            catch (OperationCanceledException)
            {
                pipe?.Dispose();
                PublishConnection(
                    ServiceConnectionState.Disconnected,
                    "ipc.connect.cancelled",
                    "连接本机保护服务已取消，当前保护状态不可用。");
                throw;
            }
            catch (Exception exception) when (exception is IOException
                or TimeoutException
                or IpcProtocolException
                or UnauthorizedAccessException)
            {
                pipe?.Dispose();
                PublishConnection(
                    ServiceConnectionState.Disconnected,
                    "ipc.connect.failed",
                    "无法连接本机保护服务，当前保护状态不可用。");
                throw new ServiceUnavailableException(
                    "无法连接本机保护服务。",
                    exception);
            }
            finally
            {
                pipe?.Dispose();
            }
        }
        finally
        {
            _connectionGate.Release();
        }
    }

    public async ValueTask<CommandResult> SendCommandAsync(
        ClientCommandKind kind,
        OutageId? outageId = null,
        bool riskConfirmed = false,
        Guid? riskChallengeId = null,
        DuskFlowFenceSettings? settings = null,
        long? expectedSettingsRevision = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return await SendCommandCoreAsync(
            kind,
            outageId,
            riskConfirmed,
            riskChallengeId,
            settings,
            expectedSettingsRevision,
            waitForResult: true,
            cancellationToken).ConfigureAwait(false)
            ?? throw new ServiceUnavailableException("服务没有返回命令结果。");
    }

    public async ValueTask<StatusSnapshot> WaitForStatusAsync(
        Func<StatusSnapshot, bool> predicate,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(predicate);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(timeout, TimeSpan.Zero);

        var current = LastVerifiedStatus;
        if (current is not null && predicate(current))
        {
            return current;
        }

        var completion = new TaskCompletionSource<StatusSnapshot>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        void OnStatus(object? sender, VerifiedStatusReceived update)
        {
            if (predicate(update.Snapshot))
            {
                completion.TrySetResult(update.Snapshot);
            }
        }

        void OnConnection(object? sender, ServiceConnectionChanged update)
        {
            if (update.State is ServiceConnectionState.Disconnected
                or ServiceConnectionState.Untrusted)
            {
                completion.TrySetException(new ServiceUnavailableException(
                    "等待服务状态时连接已中断。"));
            }
        }

        StatusReceived += OnStatus;
        ConnectionChanged += OnConnection;
        try
        {
            current = LastVerifiedStatus;
            if (current is not null && predicate(current))
            {
                completion.TrySetResult(current);
            }

            using var timeoutCancellation = new CancellationTokenSource(timeout);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken,
                timeoutCancellation.Token);
            try
            {
                return await completion.Task.WaitAsync(linked.Token)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (
                timeoutCancellation.IsCancellationRequested
                && !cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException("等待服务确认恢复超时。");
            }
        }
        finally
        {
            StatusReceived -= OnStatus;
            ConnectionChanged -= OnConnection;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        await _connectionGate.WaitAsync().ConfigureAwait(false);
        try
        {
            await CloseSessionAsync().ConfigureAwait(false);
            PublishConnection(
                ServiceConnectionState.Disconnected,
                "ipc.client.disposed",
                "客户端已断开本机保护服务。");
        }
        finally
        {
            _connectionGate.Release();
            _connectionGate.Dispose();
            _writeGate.Dispose();
        }
    }

    private static byte[] ValidateServiceHello(
        ServiceHello hello,
        string expectedChallenge)
    {
        ArgumentNullException.ThrowIfNull(hello);
        if (hello.ProtocolVersion != IpcProtocol.CurrentVersion)
        {
            throw new ServiceTrustException(
                "ipc.protocol.mismatch",
                "本机服务协议版本不兼容。");
        }

        if (string.IsNullOrWhiteSpace(hello.ServiceVersion)
            || hello.ServiceVersion.Length > 128
            || hello.ServiceVersion.Any(char.IsControl))
        {
            throw new ServiceTrustException(
                "ipc.service-version.invalid",
                "本机服务版本字段无效。");
        }

        if (hello.LeaseId == Guid.Empty
            || !hello.AppIdentityVerified
            || string.IsNullOrWhiteSpace(hello.AppIdentityReasonCode))
        {
            throw new ServiceTrustException(
                "ipc.service-identity.rejected",
                "本机服务未验证当前应用身份。");
        }

        if (!FixedTimeBase64Equals(hello.ClientChallenge, expectedChallenge))
        {
            throw new ServiceTrustException(
                "ipc.challenge.mismatch",
                "本机服务握手挑战不匹配。");
        }

        if (!TryDecodeExact(
                hello.SessionNonce,
                IpcHandshake.SessionNonceBytes,
                out var sessionNonce))
        {
            throw new ServiceTrustException(
                "ipc.session-nonce.invalid",
                "本机服务会话随机数无效。");
        }

        CryptographicOperations.ZeroMemory(sessionNonce);
        if (!TryDecodeExact(
                hello.StatusSigningKey,
                StatusSnapshotSigningKeyBytes,
                out var signingKey))
        {
            throw new ServiceTrustException(
                "ipc.status-key.invalid",
                "本机服务状态签名密钥无效。");
        }

        if (!IpcLeasePolicy.Accepts(hello))
        {
            CryptographicOperations.ZeroMemory(signingKey);
            throw new ServiceTrustException(
                "ipc.lease-policy.invalid",
                "本机服务租约参数无效。");
        }

        return signingKey;
    }

    private const int StatusSnapshotSigningKeyBytes = 32;

    private static bool FixedTimeBase64Equals(string supplied, string expected)
    {
        var leftValid = TryDecodeExact(
            supplied,
            IpcHandshake.ChallengeBytes,
            out var left);
        var rightValid = TryDecodeExact(
            expected,
            IpcHandshake.ChallengeBytes,
            out var right);
        if (!leftValid || !rightValid)
        {
            CryptographicOperations.ZeroMemory(left);
            CryptographicOperations.ZeroMemory(right);
            return false;
        }

        var equal = CryptographicOperations.FixedTimeEquals(left, right);
        CryptographicOperations.ZeroMemory(left);
        CryptographicOperations.ZeroMemory(right);
        return equal;
    }

    private static bool TryDecodeExact(string? value, int length, out byte[] bytes)
    {
        bytes = [];
        if (string.IsNullOrWhiteSpace(value) || value.Length > 512)
        {
            return false;
        }

        try
        {
            bytes = Convert.FromBase64String(value);
            if (bytes.Length == length)
            {
                return true;
            }

            CryptographicOperations.ZeroMemory(bytes);
            bytes = [];
            return false;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private async Task<CommandResult?> SendCommandCoreAsync(
        ClientCommandKind kind,
        OutageId? outageId,
        bool riskConfirmed,
        Guid? riskChallengeId,
        DuskFlowFenceSettings? settings,
        long? expectedSettingsRevision,
        bool waitForResult,
        CancellationToken cancellationToken)
    {
        NamedPipeClientStream pipe;
        ServiceSession session;
        lock (_stateGate)
        {
            if (_connectionState != ServiceConnectionState.Connected
                || _pipe is null
                || _session is null)
            {
                throw new ServiceUnavailableException(
                    "本机保护服务未连接，无法发送命令。");
            }

            pipe = _pipe;
            session = _session;
        }

        var requestId = Guid.NewGuid();
        TaskCompletionSource<CommandResult>? completion = null;
        if (waitForResult)
        {
            completion = new TaskCompletionSource<CommandResult>(
                TaskCreationOptions.RunContinuationsAsynchronously);
            if (!_pending.TryAdd(requestId, completion))
            {
                throw new InvalidOperationException("无法登记 IPC 命令。");
            }
        }

        try
        {
            await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var sequence = checked(++_commandSequence);
                long expectedStatusSequence;
                lock (_stateGate)
                {
                    expectedStatusSequence = _statusSequence;
                }

                var command = new ClientCommand(
                    requestId,
                    session.LeaseId,
                    sequence,
                    expectedStatusSequence,
                    session.SessionNonce,
                    kind,
                    outageId,
                    riskConfirmed,
                    DateTimeOffset.UtcNow)
                {
                    Settings = settings,
                    ExpectedSettingsRevision = expectedSettingsRevision,
                    RiskChallengeId = riskChallengeId,
                };
                await IpcFraming.WriteAsync(pipe, command, cancellationToken)
                    .ConfigureAwait(false);
            }
            finally
            {
                _writeGate.Release();
            }

            if (!waitForResult)
            {
                return null;
            }

            using var timeout = new CancellationTokenSource(CommandTimeout);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken,
                timeout.Token);
            try
            {
                return await completion!.Task.WaitAsync(linked.Token)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (
                timeout.IsCancellationRequested
                && !cancellationToken.IsCancellationRequested)
            {
                throw new ServiceUnavailableException("等待服务命令结果超时。");
            }
        }
        catch (Exception exception) when (exception is IOException
            or IpcProtocolException)
        {
            HandleTransportFailure(
                ServiceConnectionState.Disconnected,
                "ipc.write.failed",
                "与本机保护服务的连接已中断。",
                exception);
            throw new ServiceUnavailableException("发送服务命令失败。", exception);
        }
        finally
        {
            if (waitForResult)
            {
                _pending.TryRemove(requestId, out _);
            }
        }
    }

    private async Task ReadMessagesAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                var pipe = GetConnectedPipe();
                var message = await IpcFraming.ReadAsync<ServiceMessage>(
                    pipe,
                    cancellationToken).ConfigureAwait(false);
                ProcessServiceMessage(message);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (ServiceTrustException exception)
        {
            HandleTransportFailure(
                ServiceConnectionState.Untrusted,
                exception.ReasonCode,
                exception.Message,
                exception);
        }
        catch (Exception exception) when (exception is IOException
            or IpcProtocolException
            or ObjectDisposedException)
        {
            HandleTransportFailure(
                ServiceConnectionState.Disconnected,
                "ipc.read.failed",
                "与本机保护服务的连接已中断，当前保护状态不可用。",
                exception);
        }
    }

    private void ProcessServiceMessage(ServiceMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (message.MessageId == Guid.Empty || message.SentAt == default)
        {
            throw new ServiceTrustException(
                "ipc.message.invalid",
                "本机服务发送了无效消息。");
        }

        if (message.CommandResult is not null)
        {
            if (message.CorrelationId != message.CommandResult.RequestId)
            {
                throw new ServiceTrustException(
                    "ipc.command-correlation.invalid",
                    "本机服务命令结果关联无效。");
            }

            if (_pending.TryGetValue(message.CommandResult.RequestId, out var completion))
            {
                completion.TrySetResult(message.CommandResult);
            }
        }

        if (message.Status is null)
        {
            if (message.Kind is ServiceMessageKind.StatusUpdated
                or ServiceMessageKind.PromptRequired)
            {
                throw new ServiceTrustException(
                    "ipc.status.missing",
                    "本机服务状态消息缺少签名状态。");
            }

            return;
        }

        StatusSnapshotSigner signer;
        ServiceSession session;
        lock (_stateGate)
        {
            signer = _signer
                ?? throw new ServiceTrustException(
                    "ipc.status-key.missing",
                    "状态签名验证器不可用。");
            session = _session
                ?? throw new ServiceTrustException(
                    "ipc.lease.missing",
                    "服务租约不可用。");
        }

        if (!signer.Verify(message.Status))
        {
            throw new ServiceTrustException(
                "ipc.status-signature.invalid",
                "服务状态签名验证失败，已停止显示保护状态。");
        }

        var snapshot = message.Status.Payload;
        lock (_stateGate)
        {
            if (snapshot.LeaseId != session.LeaseId
                || snapshot.Sequence <= _statusSequence
                || (_serviceInstanceId != Guid.Empty
                    && snapshot.ServiceInstanceId != _serviceInstanceId))
            {
                throw new ServiceTrustException(
                    "ipc.status-replay.invalid",
                    "服务状态序列或租约无效，已停止显示保护状态。");
            }

            if (snapshot.ServiceInstanceId == Guid.Empty
                || snapshot.CreatedAt == default
                || snapshot.Generation < 0)
            {
                throw new ServiceTrustException(
                    "ipc.status-payload.invalid",
                    "服务状态内容无效。");
            }

            _serviceInstanceId = snapshot.ServiceInstanceId;
            _statusSequence = snapshot.Sequence;
            _lastVerifiedStatus = snapshot;
        }

        var update = new VerifiedStatusReceived(snapshot, message.Kind);
        StatusReceived?.Invoke(this, update);
        if (message.Kind == ServiceMessageKind.PromptRequired)
        {
            PromptRequested?.Invoke(this, update);
        }
    }

    private async Task SendHeartbeatsAsync(CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(HeartbeatPeriod);
        try
        {
            while (await timer.WaitForNextTickAsync(cancellationToken)
                .ConfigureAwait(false))
            {
                await SendCommandCoreAsync(
                    ClientCommandKind.Heartbeat,
                    outageId: null,
                    riskConfirmed: false,
                    riskChallengeId: null,
                    settings: null,
                    expectedSettingsRevision: null,
                    waitForResult: false,
                    cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (ServiceUnavailableException)
        {
        }
    }

    private NamedPipeClientStream GetConnectedPipe()
    {
        lock (_stateGate)
        {
            return _pipe
                ?? throw new ServiceUnavailableException("本机保护服务未连接。");
        }
    }

    private void HandleTransportFailure(
        ServiceConnectionState state,
        string reasonCode,
        string userMessage,
        Exception exception)
    {
        CancellationTokenSource? cancellation;
        NamedPipeClientStream? pipe;
        StatusSnapshotSigner? signer;
        lock (_stateGate)
        {
            cancellation = _sessionCancellation;
            _sessionCancellation = null;
            pipe = _pipe;
            _pipe = null;
            signer = _signer;
            _signer = null;
            _session = null;
            _lastVerifiedStatus = null;
            _serviceInstanceId = Guid.Empty;
            _statusSequence = 0;
        }

        cancellation?.Cancel();
        pipe?.Dispose();
        signer?.Dispose();
        foreach (var pending in _pending.Values)
        {
            pending.TrySetException(new ServiceUnavailableException(
                userMessage,
                exception));
        }

        _pending.Clear();
        PublishConnection(state, reasonCode, userMessage);
    }

    private async ValueTask CloseSessionAsync()
    {
        CancellationTokenSource? cancellation;
        NamedPipeClientStream? pipe;
        StatusSnapshotSigner? signer;
        Task? reader;
        Task? heartbeat;
        lock (_stateGate)
        {
            cancellation = _sessionCancellation;
            _sessionCancellation = null;
            pipe = _pipe;
            _pipe = null;
            signer = _signer;
            _signer = null;
            _session = null;
            _lastVerifiedStatus = null;
            _serviceInstanceId = Guid.Empty;
            _statusSequence = 0;
            reader = _readerTask;
            heartbeat = _heartbeatTask;
            _readerTask = null;
            _heartbeatTask = null;
        }

        cancellation?.Cancel();
        pipe?.Dispose();
        signer?.Dispose();
        foreach (var pending in _pending.Values)
        {
            pending.TrySetException(new ServiceUnavailableException(
                "本机保护服务会话已关闭。"));
        }

        _pending.Clear();
        await AwaitBackgroundTaskAsync(reader).ConfigureAwait(false);
        await AwaitBackgroundTaskAsync(heartbeat).ConfigureAwait(false);
        cancellation?.Dispose();
    }

    private static async ValueTask AwaitBackgroundTaskAsync(Task? task)
    {
        if (task is null || task.Id == Task.CurrentId)
        {
            return;
        }

        try
        {
            await task.ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is OperationCanceledException
            or ServiceUnavailableException
            or ObjectDisposedException)
        {
        }
    }

    private void PublishConnection(
        ServiceConnectionState state,
        string reasonCode,
        string userMessage)
    {
        var changed = false;
        lock (_stateGate)
        {
            if (_connectionState != state
                || state is ServiceConnectionState.Disconnected
                    or ServiceConnectionState.Untrusted)
            {
                _connectionState = state;
                if (state != ServiceConnectionState.Connected)
                {
                    _lastVerifiedStatus = null;
                }

                changed = true;
            }
        }

        if (changed)
        {
            ConnectionChanged?.Invoke(
                this,
                new ServiceConnectionChanged(state, reasonCode, userMessage));
        }
    }

    private sealed record ServiceSession(Guid LeaseId, string SessionNonce);
}
