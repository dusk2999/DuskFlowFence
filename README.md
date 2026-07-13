# DuskFlowFence

> 让每一种流量走正确的出口

DuskFlowFence 是面向 Windows 11 x64 与 v2rayN TUN 的双出口流量分流和防泄漏工具。项目目前处于开发骨架阶段，尚未实现有效网络保护，不能用于真实环境的泄漏防护。

## 当前基线

- 产品需求：[docs/duskflowfence/product-requirements.md](docs/duskflowfence/product-requirements.md)
- 技术架构：[docs/duskflowfence/technical-architecture.md](docs/duskflowfence/technical-architecture.md)
- 旧 RoutePilot 归档：[archive/routepilot-2026-07-13/ARCHIVE.md](archive/routepilot-2026-07-13/ARCHIVE.md)

本项目不继承 RoutePilot 的主机路由实现。DuskFlowFence 使用独立 Direct Relay、DNS Broker、v2rayN 运行配置适配和 WFP 动态守卫，二者的安全模型不同。

## 构建

要求：

- Windows 11 x64；
- .NET SDK 10.0.204 或同一功能带的更新补丁；
- 后续真实网络集成测试需要管理员权限。

基础命令：

    dotnet restore DuskFlowFence.sln
    dotnet build DuskFlowFence.sln
    dotnet test DuskFlowFence.sln

## 项目结构

| 项目 | 职责 |
|---|---|
| DuskFlowFence.App | WPF 主界面、托盘、向导和弹窗 |
| DuskFlowFence.Service | 高权限策略协调与恢复 |
| DuskFlowFence.Domain | 事实、状态机、策略和安全不变量 |
| DuskFlowFence.Network.Abstractions | 网络能力抽象 |
| DuskFlowFence.Network.Windows | Windows IP Helper、WLAN、WFP 和 DNS 接入 |
| DuskFlowFence.DirectRelay | 受限直连中继 |
| DuskFlowFence.DnsBroker | 校园内部 DNS 与外部 DoH |
| DuskFlowFence.V2rayN.Abstractions | v2rayN 兼容契约 |
| DuskFlowFence.V2rayN.V7 | v2rayN 7.x 精确版本适配 |
| DuskFlowFence.Update | 非强制更新检查 |
| DuskFlowFence.Maintenance | 安装、卸载与离线恢复 |
| DuskFlowFence.Tests.Unit | 纯逻辑和属性测试 |
| DuskFlowFence.Tests.Integration | Windows 与适配器集成测试 |
| DuskFlowFence.Tests.Leak | 双接口抓包和泄漏验收工具 |

## 开发顺序

第一阶段严格执行技术架构的 Phase 0：

1. 证明目标 v2rayN 版本能够受监督地重载核心；
2. 证明 Xray 和 sing-box 的 direct 出站能够进入 Direct Relay；
3. 证明 proxy 出站能够显式绑定手机接口；
4. 建立 WFP CoreCampusGuard；
5. 完成节点切换的双接口抓包；
6. 验证 TCP、UDP 和异常恢复原型。

任何一项不能可靠完成时都应回到架构评审，不使用“文件监听足够快”等竞态方案代替。

## 许可证与关系说明

计划以 GNU GPL-3.0-only 发布。DuskFlowFence 与既有 FlowFence 研究项目、v2rayN、Xray 和 sing-box 均无隶属关系。
