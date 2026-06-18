using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Input;
using RoutePilot.Core.Models;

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
    public string StatusText { get; private set; } = "RoutePilot is ready.";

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

    private void AddNode()
    {
        if (string.IsNullOrWhiteSpace(NewNodeName) || string.IsNullOrWhiteSpace(NewNodeHost))
        {
            StatusText = "Node name and host are required.";
            OnPropertyChanged(nameof(StatusText));
            return;
        }

        int? port = int.TryParse(NewNodePort, out var parsedPort) ? parsedPort : null;
        var node = NodeConfig.Create(NewNodeName.Trim(), NewNodeHost.Trim(), port);
        Nodes.Add(node);
        Config.Nodes.Add(node);
        StatusText = $"Added node {NewNodeName.Trim()}.";
        OnPropertyChanged(nameof(StatusText));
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
