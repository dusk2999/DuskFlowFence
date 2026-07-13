using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Input;
using RoutePilot.Core.Models;
using RoutePilot.Core.Services;

namespace RoutePilot.Core.ViewModels;

public sealed class MainViewModel : INotifyPropertyChanged
{
    private readonly RelayCommand _removeSelectedNodeCommand;
    private NodeConfig? _selectedNode;

    public RoutePilotConfig Config { get; } = new();
    public ObservableCollection<NodeConfig> Nodes { get; } = new();

    public string NewNodeName { get; set; } = "";
    public string NewNodeHost { get; set; } = "";
    public string NewNodePort { get; set; } = "";
    public string StatusText { get; private set; } = "RoutePilot 已就绪。";
    public string UsageGuideText { get; } = """
        使用步骤：
        1. 在“总览”页填写校园有线网接口和手机热点接口，保持校园有线网作为默认出口。
        2. 在“代理节点”页添加代理节点的域名或公网 IPv4 地址，RoutePilot 会为解析出的节点 IP 规划 /32 主机路由。
        3. 以管理员权限运行 RoutePilot，路由和接口跃点数修改通常需要管理员权限。
        4. 保持 v2rayN 或其他代理客户端负责应用流量分流；RoutePilot 只管理本机 Windows 路由，不修改代理配置。
        5. 手机热点断开后重新连接时，后台监控会按配置恢复 RoutePilot 记录的托管路由。
        6. 需要恢复时，使用“恢复”页回滚 RoutePilot 托管路由，避免手工删除其他系统路由。
        """;

    public ICommand AddNodeCommand { get; }
    public ICommand RemoveSelectedNodeCommand { get; }

    public NodeConfig? SelectedNode
    {
        get => _selectedNode;
        set
        {
            if (Equals(_selectedNode, value))
            {
                return;
            }

            _selectedNode = value;
            OnPropertyChanged();
            _removeSelectedNodeCommand.RaiseCanExecuteChanged();
        }
    }

    public MainViewModel()
    {
        AddNodeCommand = new RelayCommand(_ => AddNode());
        _removeSelectedNodeCommand = new RelayCommand(_ => RemoveSelectedNode(), _ => SelectedNode is not null);
        RemoveSelectedNodeCommand = _removeSelectedNodeCommand;
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public void SetStatus(string statusText)
    {
        StatusText = statusText;
        OnPropertyChanged(nameof(StatusText));
    }

    public async Task LoadAsync(string configPath)
    {
        var loaded = await ConfigStore.LoadAsync(configPath, CancellationToken.None);
        var loadedNodes = loaded.Nodes ?? [];
        var loadedManagedRoutes = loaded.ManagedRoutes ?? [];

        Config.CampusInterfaceAlias = loaded.CampusInterfaceAlias;
        Config.CampusInterfaceIndex = loaded.CampusInterfaceIndex;
        Config.HotspotInterfaceAlias = loaded.HotspotInterfaceAlias;
        Config.HotspotInterfaceIndex = loaded.HotspotInterfaceIndex;
        Config.CampusMetric = loaded.CampusMetric;
        Config.HotspotMetric = loaded.HotspotMetric;
        Config.StoreMode = loaded.StoreMode;
        Config.DnsRefreshSeconds = loaded.DnsRefreshSeconds;
        Config.SupervisorIntervalSeconds = loaded.SupervisorIntervalSeconds;
        Config.RestoreOnGatewayChange = loaded.RestoreOnGatewayChange;
        Config.RestoreOnRouteLoss = loaded.RestoreOnRouteLoss;
        Config.Nodes.Clear();
        Config.Nodes.AddRange(loadedNodes);
        Nodes.Clear();
        foreach (var node in loadedNodes)
        {
            Nodes.Add(node);
        }

        Config.ManagedRoutes.Clear();
        Config.ManagedRoutes.AddRange(loadedManagedRoutes);
        SelectedNode = null;
        OnPropertyChanged(nameof(Config));
    }

    private void AddNode()
    {
        if (string.IsNullOrWhiteSpace(NewNodeName) || string.IsNullOrWhiteSpace(NewNodeHost))
        {
            SetStatus("节点名称和主机不能为空。");
            return;
        }

        int? port = int.TryParse(NewNodePort, out var parsedPort) ? parsedPort : null;
        var node = NodeConfig.Create(NewNodeName.Trim(), NewNodeHost.Trim(), port);
        Nodes.Add(node);
        Config.Nodes.Add(node);
        SetStatus($"已添加节点 {NewNodeName.Trim()}。");
        OnPropertyChanged(nameof(Config));
    }

    private void RemoveSelectedNode()
    {
        if (SelectedNode is null)
        {
            return;
        }

        Nodes.Remove(SelectedNode);
        Config.Nodes.Remove(SelectedNode);
        SelectedNode = null;
        OnPropertyChanged(nameof(Config));
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
}
