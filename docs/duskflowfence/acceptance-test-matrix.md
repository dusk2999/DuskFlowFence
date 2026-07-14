# DuskFlowFence 发布前验收矩阵

本文件是发布闸门，不是功能愿望清单。自动化测试、应用内运行时自检和真实双出口抓包是三类不同证据，任何一类都不能冒充另一类。

## 放行规则

- 候选必须由精确 clean、已推送的注释标签构建，并通过 SDK/runtime、NuGet 漏洞、格式、Unit、Integration、完整 payload 清单、强制签名与发布基础设施校验。
- 首次向导必须在当前机器上通过五项运行时自检：代理 TCP、代理 UDP、外部 DNS、IPv6、恢复能力。
- 正式推荐给其他同学前，必须在真实校园出口与真实手机出口上完成下面的抓包场景。
- `Unknown`、`Unavailable`、证据缺失、抓包为空或恢复后仍有受管残留，都按未通过处理。
- 本地验证安装包只能用于开发检查，不能改名冒充候选或正式更新资产，也不能生成可晋升的正式证据。

## 自动化闸门

在 Windows 11 x64 的仓库根目录执行：

```powershell
dotnet restore DuskFlowFence.sln
dotnet build DuskFlowFence.sln -c Release --no-restore
dotnet test tests\DuskFlowFence.Tests.Unit\DuskFlowFence.Tests.Unit.csproj -c Release --no-build
dotnet test tests\DuskFlowFence.Tests.Integration\DuskFlowFence.Tests.Integration.csproj -c Release --no-build
dotnet format DuskFlowFence.sln --verify-no-changes
pwsh -NoProfile -File scripts\Test-ReleaseInfrastructure.ps1
```

构建必须由 `global.json` 选中 SDK 10.0.301；正式与本地验证脚本会解析所有
payload `.deps.json`，确认 Microsoft.NETCore.App 和
Microsoft.WindowsDesktop.App 的 self-contained `win-x64` runtime pack 都是
当前审核常量 10.0.9。正式发布还必须通过 NuGet 直接与传递依赖漏洞闸门。
管理员权限和真实接口缺失导致的 Integration skip 必须逐项记录；skip 不等于通过，候选构建会直接拒绝任何 skip。

## 应用内运行时自检

应用内自检用于阻止首次向导在明显不安全的状态下完成。它必须读取当前受监督 core、WFP generation、DNS checkpoint、helper 进程和绑定套接字等实时证据。它不声称替代 PktMon 抓包。

| 检查 | 最低通过证据 |
|---|---|
| 代理 TCP | SOCKS 握手后 CONNECT 已实际交给受管 core；允许态时同一精确 PID/路径拥有目标出口源地址套接字；阻断态时该请求已发出但校园外层套接字为零 |
| 代理 UDP | SOCKS UDP associate 后测试数据报已实际交给受管 core；允许态证明目标出口，阻断态不得用本地 SOCKS 缺失或节点故障冒充策略阻断 |
| 外部 DNS | DNS Broker 属于当前 generation、配置与 checkpoint 匹配；外部 DoH 路径启用且绑定手机出口 |
| IPv6 | 手机可用时 IPv6 代理请求走手机；手机不可用且未授权时校园 IPv6 guard 保持阻断；临时授权时才允许校园 IPv6 |
| 恢复能力 | journal、DNS checkpoint、core swap、helper 身份和 WFP 所有权均可验证；不得以破坏当前会话的方式伪造“恢复成功” |

## 真实双出口抓包准备

1. 先按根目录 README 生成强制签名、不可发布的候选。使用管理员终端运行
   `artifacts\release-candidates\<版本>\tools\leak-testing\DuskFlowFence.Tests.Leak.exe list-components`，
   记录校园 NIC 和手机 NIC 的 PktMon component ID。该冻结工具是独立
   self-contained 验收工具，不会被安装器安装。
2. 对两个接口分别记录当前全部 relevant unicast：所有 IPv4，以及除 link-local / multicast 外的所有 IPv6。少填任一地址会被工具拒绝。
3. 记录活动代理节点和配置 DoH bootstrap 的 IP；这些地址不得写进公开 issue 或诊断包。
4. 每个场景同时选择两个 NIC，并同时提供 `--campus-source` 与 `--mobile-source`。
5. 对代理节点或 `--doh-target` 同时使用 `--forbid` 和 `--expect-mobile`：校园侧不得出现，手机侧必须出现；目标必须是校园网段之外的公网 IP。
6. 对 `172.16.206.150` 和一个明确的校园 DNS 使用 `--expect-campus`，证明登录页与校园内部域名 DNS 确实从校园可达。

示例：

```powershell
$candidateRoot = (Resolve-Path 'artifacts\release-candidates\1.0.0').Path
$leakTool = Join-Path $candidateRoot 'tools\leak-testing\DuskFlowFence.Tests.Leak.exe'

& $leakTool capture `
  --build-manifest (Join-Path $candidateRoot 'candidate-manifest.json') `
  --payload-root (Join-Path $candidateRoot 'payload') `
  --v2rayn-exe 'C:\path\to\v2rayN.exe' `
  --v2rayn-version 7.23.4 `
  --core-exe 'C:\path\to\xray.exe' `
  --core-kind xray `
  --core-version '<xray version 输出的版本号>' `
  --output-dir D:\dff-evidence `
  --campus-component <校园NIC-ID> `
  --mobile-component <手机NIC-ID> `
  --seconds 45 `
  --campus-source <校园IPv4> `
  --mobile-source <手机IPv4> `
  --proxy-target <当前节点IP> `
  --ipv6-target <真实公网IPv6测试目标> `
  --direct-target <由v2rayN判为直连的公网IPv4目标> `
  --campus-dns-suffix <校园内部DNS后缀> `
  --campus-beacon http://172.16.206.150/cas/login.action `
  --forbid <当前节点IP> `
  --expect-mobile <当前节点IP> `
  --doh-target <加密DNS-bootstrap-IP> `
  --forbid <加密DNS-bootstrap-IP> `
  --expect-mobile <加密DNS-bootstrap-IP> `
  --allow-campus-dns <校园DNS-IP> `
  --expect-campus <校园DNS-IP> `
  --expect-campus 172.16.206.150 `
  --campus-prefix 172.16.0.0/12 `
  --scenario wired-campus-wifi-mobile-xray
```

`--proxy-target` 是受管 core 实际节点外层连接，`--ipv6-target` 是必须由 core
处理的真实公网 IPv6 逻辑目标，`--direct-target` 必须命中 v2rayN 的直连规则并由
Direct Relay 从校园出口建立连接；三者不能用 TEST-NET、回环或校园地址占位。
`--campus-dns-suffix` 必须与应用配置中的校园内部后缀一致。

临时授权场景不用手机正证据，而是分别用 `--expect-campus-proxy` 和
`--expect-campus-doh` 声明本次 outage 精确授权的代理与 DoH 目标；其中至少一个
代理目标必须是公网 IPv6。`--core-kind` 必须按本次场景填写 `xray` 或 `sing-box`，`--core-version` 必须
填写对应核心 `version` 命令显示的版本号。工具生成的 evidence
schema-v2 manifest 必须保留候选 manifest 的路径、大小与哈希、完整递归 payload
清单及其摘要、冻结验收工具清单摘要、OS、v2rayN 7.23.4 以及实际核心文件
provenance；缺少其中任一项、出现重复/未知字段、抓包为空或工具重放结果不同，
都不能作为发布证据。

## 必测场景

正式晋升只接受以下 10 个精确 `--scenario` 标签，每个标签恰好一份独立证据；不能用别名、合并抓包或额外场景替换。

| 精确场景标签 | 操作 | 必须观察到的结果 |
|---|---|---|
| `wired-campus-wifi-mobile-xray` | 有线校园 + Wi-Fi 手机，Xray；访问校园页和代理目标 | 校园与手机两个预期流都出现，代理节点/外部 DNS/公共 IPv6 不出现在校园源 |
| `wifi-campus-usb-mobile-xray` | Wi-Fi `aygxy` + USB 手机共享，Xray | 介质角色交换后仍由接口证据决定出口，校园与手机两个预期流都出现 |
| `mobile-loss-blocked-xray` | 断开手机并拒绝授权，触发代理目标 | 校园侧保有真实基线流量，但禁止目标、外部 DNS 和公共 IPv6 不得从校园源出现 |
| `mobile-loss-temporary-campus-override-xray` | 手机断开后完成二次风险确认并临时授权 | 当前 outage 的声明校园流量被观察到；授权不得扩展到其他 outage |
| `mobile-restore-revokes-override-xray` | 在临时授权期间恢复手机 | 旧校园授权立即失效，声明代理目标重新只在手机源出现 |
| `node-switch-subscription-xray` | 切换单活动节点并更新订阅；分别声明旧、新两个公网节点 IP | 旧、新节点均只在手机源出现，受监督真实 core 的 PID/StartedAt 必须变化，无校园抢跑 |
| `wired-campus-wifi-mobile-sing-box` | 有线校园 + Wi-Fi 手机，sing-box | 与 Xray 双出口场景相同的正、负证据全部成立 |
| `app-explicit-exit-restores` | 托盘点击退出 | 校园基线流存在；服务仍 Running，`verify-idle` 证明 DNS/journal/受管网络状态为空闲基线 |
| `app-crash-restores` | 保护状态下强制结束 App | UI lease 失效后恢复；服务仍 Running，`verify-idle` 通过且校园基线流存在 |
| `service-restart-journal-first` | 在隔离测试机终止服务并让 SCM 重启 | 动态 WFP/Job 终止生效；重启先按 journal 恢复，随后代理目标重新只在手机源出现 |

节点故障、继续阻断去重、升级/卸载冲突等仍是产品验收项，但不能替代上述正式发布证据集合。

## 恢复完成的判定

管理员终端执行：

```powershell
DuskFlowFence.Maintenance.exe restore --json
DuskFlowFence.Maintenance.exe verify-clean --json
```

只有 `verify-clean` 返回 0，并同时证明服务已停止、journal/DNS checkpoint 不存在、受管 helper/core 记录已清理、DuskFlowFence WFP provider/sublayer/filter 均不存在，才算完全恢复。冲突返回非零时必须保留证据并停止卸载。

App 正常退出或崩溃场景不应停止服务，因此使用 `verify-idle --json`：它只在服务仍为 `Running`，同时 DNS checkpoint、recovery journal 与其他受管残留均不存在时返回 0。该报告必须作为 `lifecycle-report.json` 纳入相应证据目录。

## 证据归档

每次实机验收保留工具生成的 `evidence-manifest.json`、`service-evidence.json`、`report.json`、`capture-campus.pcapng`、`capture-mobile.pcapng`、原始 `capture.etl`、`pktmon-components.json`，以及生命周期场景的 `lifecycle-report.json`。`service-evidence.json` 必须由受保护的 Service 状态目录导出，并严格绑定同一候选 payload 摘要、capture run、场景、连续的 Begin/Probe/End 游标、真实 App IPC 回执、策略 generation、进程映像哈希和主动探针；缺失本地 SOCKS、节点故障或非连续命令都不能自证“阻断成功”。服务重启场景还必须证明命令游标跨两个 Service PID 连续推进。

两份 PCAP 是从同一 ETL 按校园/手机 component ID 分别导出的，10 个场景不得复用同一 ETL/PCAP 哈希组合。发布治理会把 Service 的“已发出请求但没有校园外层套接字”与 PCAP 的“校园侧禁止目标为零”交叉验证；任一侧单独成立都不够。PCAP 和 ETL 只进入受控证据存储；正式发布目录只记录证据 manifest 的 SHA-256 与摘要，不复制原始抓包。对外分享前删除订阅、节点凭据、个人账号、校园账号、完整内网拓扑和可识别设备的信息。
