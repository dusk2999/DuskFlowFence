# DuskFlowFence

> 让每一种流量走正确的出口

DuskFlowFence 是面向 Windows 11 x64 与 v2rayN TUN 的双出口流量分流和防泄漏工具。当前源码已进入发布候选收口阶段，但尚未完成真实校园出口与手机出口的全场景抓包验收；未经该验收的本地构建不能被当作“已经证明无泄漏”的正式版本。

## 当前基线

- 产品需求：[docs/duskflowfence/product-requirements.md](docs/duskflowfence/product-requirements.md)
- 技术架构：[docs/duskflowfence/technical-architecture.md](docs/duskflowfence/technical-architecture.md)
- 中文用户手册：[docs/duskflowfence/user-guide.zh-CN.md](docs/duskflowfence/user-guide.zh-CN.md)
- 发布前验收矩阵：[docs/duskflowfence/acceptance-test-matrix.md](docs/duskflowfence/acceptance-test-matrix.md)
- 维护与离线恢复命令：[docs/duskflowfence/maintenance-cli.md](docs/duskflowfence/maintenance-cli.md)
- 旧 RoutePilot 内容保留在源码仓库的 `archive/routepilot-2026-07-13` 中，不随安装包分发。

本项目不继承 RoutePilot 的主机路由实现。DuskFlowFence 使用独立 Direct Relay、DNS Broker、v2rayN 运行配置适配和 WFP 动态守卫，二者的安全模型不同。

## 构建

要求：

- Windows 11 x64；
- .NET SDK 10.0.301（`global.json` 禁止自动滚动到其他 SDK）；
- 当前审核并固定的 self-contained runtime pack 为 Microsoft.NETCore.App 10.0.9 和 Microsoft.WindowsDesktop.App 10.0.9；
- WFP、DNS 修改、服务维护和真实网络抓包需要管理员权限。

基础命令：

    dotnet restore DuskFlowFence.sln
    dotnet build DuskFlowFence.sln
    dotnet test DuskFlowFence.sln

## Windows x64 发布

正式发布是不可跳步的两阶段流程。源码必须是 clean `HEAD`，恰好位于已推送到匹配 `origin` 的注释标签 `v<版本>`；没有 `AllowDirty`、无签名或本地标签兜底。

先用当前有效的代码签名证书构建不可发布候选。`SignToolPath` 必须指向 Windows SDK x64 `signtool.exe`，时间戳地址必须是无凭据 HTTPS URL：

```powershell
pwsh -NoProfile -File scripts/Build-ReleaseCandidate.ps1 `
  -Version 1.0.0 `
  -RepositoryOwner owner `
  -RepositoryName repository `
  -SignToolPath 'C:\Program Files (x86)\Windows Kits\10\bin\<sdk>\x64\signtool.exe' `
  -SignCertificateThumbprint '<40位SHA-1指纹>' `
  -SignTimestampUrl 'https://<timestamp-service>'
```

候选构建从精确标签归档源码，在隔离的 NuGet 配置和包缓存中还原，执行漏洞、格式、Unit 与 Integration 闸门，拒绝任何 skip，再发布 self-contained `win-x64` 载荷。所有 DuskFlowFence payload/验收工具二进制、Inno Setup 安装器和嵌入式卸载器都必须 Authenticode 签名且带时间戳；候选固定完整文件清单、签名者 SPKI、公钥来源、对应源码压缩包和 `candidate-manifest.json`，并带有 `DO-NOT-PUBLISH.txt`。

随后用候选自带的冻结分析器，在真实校园与手机出口完成验收矩阵中的 10 个 schema-v2 场景。每份证据都必须绑定精确候选 manifest、完整 payload/工具清单、v2rayN 7.23.4、实际 Xray 或 sing-box 文件、Windows 构建和非空 PCAPNG。最后晋升：

```powershell
pwsh -NoProfile -File scripts/Build-Release.ps1 `
  -Version 1.0.0 `
  -RepositoryOwner owner `
  -RepositoryName repository `
  -SignCertificateThumbprint '<40位SHA-1指纹>' `
  -EvidenceManifestPath @('<场景1>', '<其余9个evidence-manifest.json>')
```

`Build-Release.ps1` 只调用晋升器，不重新构建或签名。晋升器再次验证远端标签、候选签名、完整证据并用冻结工具重放每个 PCAP；全部通过后才原子生成 `artifacts/release/<版本>`。失败时不会留下同版本正式目录。正式目录包含与被测候选字节完全一致的安装器、候选清单、对应源码、发布清单、许可/文档和递归 `SHA256SUMS.txt`，不会生成 ARM64 或便携包。安装器细节见 `installer/README.md`。

日常开发可使用 `scripts/Build-LocalValidation.ps1`。它生成未签名的 `DuskFlowFence-Setup-x64-local-validation.exe`，不注入更新源，并在文件名、安装界面、版本信息、清单和签名状态中明确标记为不可发布；同时在 `output/tools/leak-testing` 发布一个不安装的 self-contained 抓包工具包。它不能作为正式证据候选或改名发布。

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

## 安全验收

应用内五项自检用于阻止明显不安全的首次配置；管理员抓包工具则同时验证“校园侧没有敏感目标”和“同一目标确实出现在手机侧”。二者不能互相替代。完整场景、恢复判定和证据归档方式见发布前验收矩阵。

无法确认 v2rayN 版本、单活动 core、接口角色、WFP generation、DNS checkpoint 或绑定出口时，运行时必须保持阻断，不能依赖配置文件监听速度或系统默认路由进行乐观放行。

## 许可证与关系说明

本项目采用 GNU AGPL-3.0-only。DuskFlowFence 与既有 FlowFence 研究项目、v2rayN、Xray 和 sing-box 均无隶属关系。
