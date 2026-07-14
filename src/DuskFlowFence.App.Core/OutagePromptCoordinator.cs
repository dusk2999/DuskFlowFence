using DuskFlowFence.Domain;
using DuskFlowFence.Ipc;

namespace DuskFlowFence.App.Core;

public enum MobileOutageChoice
{
    AllowCampusForThisOutage,
    ContinueBlocking,
    OpenNetworkSettings,
}

public sealed class OutagePromptCoordinator
{
    private readonly object _gate = new();
    private OutageId? _currentOutage;
    private OutageId? _automaticallyPresented;
    private OutageId? _handled;

    public OutageId? CurrentOutage
    {
        get
        {
            lock (_gate)
            {
                return _currentOutage;
            }
        }
    }

    public void Observe(StatusSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        lock (_gate)
        {
            if (snapshot.ActiveOutageId != _currentOutage)
            {
                _currentOutage = snapshot.ActiveOutageId;
                _automaticallyPresented = null;
                _handled = null;
            }

            if (snapshot.ActiveOutageId is null)
            {
                _automaticallyPresented = null;
                _handled = null;
            }
        }
    }

    public bool TryBeginAutomaticPrompt(StatusSnapshot snapshot, out OutageId outageId)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        Observe(snapshot);
        lock (_gate)
        {
            if (snapshot.State != ProtectionState.MobileLostBlocked
                || !snapshot.PromptRequired
                || snapshot.ActiveOutageId is not OutageId current
                || _automaticallyPresented == current
                || _handled == current)
            {
                outageId = default;
                return false;
            }

            _automaticallyPresented = current;
            outageId = current;
            return true;
        }
    }

    public bool TryBeginManualPrompt(StatusSnapshot snapshot, out OutageId outageId)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        Observe(snapshot);
        lock (_gate)
        {
            if (snapshot.State != ProtectionState.MobileLostBlocked
                || snapshot.ActiveOutageId is not OutageId current)
            {
                outageId = default;
                return false;
            }

            outageId = current;
            return true;
        }
    }

    public bool IsCurrent(OutageId outageId)
    {
        lock (_gate)
        {
            return _currentOutage == outageId;
        }
    }

    public void MarkHandled(OutageId outageId)
    {
        lock (_gate)
        {
            if (_currentOutage == outageId)
            {
                _handled = outageId;
            }
        }
    }

    public static ClientCommandKind ToCommand(MobileOutageChoice choice) => choice switch
    {
        MobileOutageChoice.AllowCampusForThisOutage =>
            ClientCommandKind.AuthorizeCampusForCurrentOutage,
        MobileOutageChoice.ContinueBlocking => ClientCommandKind.ContinueBlocking,
        MobileOutageChoice.OpenNetworkSettings =>
            ClientCommandKind.OpenNetworkSettingsAcknowledged,
        _ => throw new ArgumentOutOfRangeException(nameof(choice)),
    };
}
