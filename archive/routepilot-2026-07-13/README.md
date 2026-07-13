# RoutePilot

RoutePilot 是一个 Windows 桌面工具，用来管理“双出口”本机路由：

- 校园有线网保持为默认出口。
- 手机 Wi-Fi 热点只作为代理节点 IP 的出口。
- v2rayN/TUN 仍负责应用流量分流，RoutePilot 不修改代理客户端配置。

RoutePilot 不修改校园网络行为，不做流量伪装，也不编辑 v2rayN 配置。第一版默认使用临时路由，并把托管路由记录在 `%APPDATA%\RoutePilot\config.json`。

## 构建

```powershell
dotnet build RoutePilot.sln
```

## 测试

```powershell
dotnet test RoutePilot.sln
```

## 运行

```powershell
dotnet run --project src\RoutePilot.App\RoutePilot.App.csproj
```

路由和接口跃点数修改通常需要管理员权限。实际使用时建议以管理员身份启动 RoutePilot。

## 使用说明

1. 连接校园有线网，并确认它可以作为默认上网出口。
2. 打开手机热点并让 Windows 连接到该 Wi-Fi。
3. 以管理员身份启动 RoutePilot。
4. 在“总览”页填写校园有线网接口和手机热点接口，按需要调整接口跃点数。
5. 在“代理节点”页添加代理节点的域名或公网 IPv4 地址，RoutePilot 会为解析出的节点 IP 规划 `/32` 主机路由。
6. 保持 v2rayN 或其他代理客户端继续负责代理规则和应用流量分流。
7. 手机热点断开后重新连接时，RoutePilot 后台监控会按配置恢复记录过的托管路由。
8. 需要清理时，使用“恢复”页回滚 RoutePilot 托管路由，避免误删系统或其他软件创建的路由。

## 界面

- “总览”：配置校园有线网接口、手机热点接口和接口跃点数。
- “使用说明”：查看内置操作步骤和安全提示。
- “代理节点”：维护代理节点域名、IP、端口和启用状态。
- “诊断”：预留给后续网络检测和命令输出。
- “恢复”：预留给停止后台监控和回滚托管路由。

## 安全边界

- RoutePilot 只管理自己配置中记录的托管路由。
- 不要把内网、网关、回环、链路本地或组播地址配置成代理节点目标。
- 如果路由命令失败，先确认 RoutePilot 是否以管理员权限运行。
