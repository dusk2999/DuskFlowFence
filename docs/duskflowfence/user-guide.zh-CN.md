# DuskFlowFence 中文用户手册

DuskFlowFence 用于 Windows 11 x64 上的双出口防误泄漏：校园网存在时，把
v2rayN 判定为代理的流量、代理节点连接、外部加密 DNS 和 IPv6 约束到手机
出口；v2rayN 判定为直连的 IPv4 和校园内网仍可使用校园出口。它不是隐身、
反检测或绕过学校管理的软件。

## 1. 使用前确认

- 系统为 Windows 11 x64；不支持 ARM64。
- 使用 v2rayN 7.23.4 的常见单活动节点 TUN 配置。
- 支持的核心为 Xray 或 sing-box；多活动核心和自定义复杂拓扑会保持阻断。
- 电脑能同时连接校园出口和手机出口。手机出口可以是 Wi-Fi 热点、USB 网络
  共享或其他由用户确认的物理网卡。
- 安装、网络保护、离线恢复和 PktMon 抓包需要管理员权限。

正式推荐给他人使用前，还必须完成真实校园网与手机网的双接口抓包验收。
本地验证安装包只用于测试，不能改名或作为正式版本分发。

## 2. 安装与首次配置

1. 核对发布目录中的 `SHA256SUMS.txt`、`release-manifest.json` 和
   `SIGNING-STATUS.txt`，并在 Windows 文件属性中确认 Authenticode 签名有效。
   正式包不提供未签名模式；未签名的 `-local-validation` 包只能用于本机开发检查。
2. 运行 `DuskFlowFence-Setup-x64.exe`；本地验收时运行带
   `-local-validation` 后缀的安装包。
3. 完成首次向导。默认校园探测地址为
   `http://172.16.206.150/cas/login.action`，默认校园 Wi-Fi SSID 为 `aygxy`，
   两者都可修改。
4. 当程序无法可靠识别手机出口时，从候选物理网卡中明确选择。程序会记住该
   网卡，但校园正证据始终优先，不能把校园接口当作手机出口。
5. 保持 v2rayN TUN 已启动，然后完成代理 TCP、代理 UDP、外部 DNS、IPv6 和
   恢复能力五项自检。任一项证据不足时不要强行放行。

程序只在检测到校园出口时自动启用保护。没有校园出口时保持观察并尽量维持
系统原有网络行为。

## 3. 正常保护时的流量

| 流量 | 正常出口 |
|---|---|
| v2rayN 判定为直连的公网 IPv4 | 校园出口或系统默认出口 |
| 校园内网与登录页 | 校园出口，并使用校园 DNS |
| v2rayN 判定为代理的流量 | 手机出口 |
| 与代理节点建立的连接 | 手机出口 |
| 校园域名之外的 DNS | 本地 DNS Broker 经手机出口访问配置的加密 DNS |
| 全部 IPv6 | 手机出口 |

如果节点自身故障，程序会提示节点可能故障并继续阻断，不会自动改走校园网。
切换节点或更新订阅时会先收紧规则，待新核心、配置和出口证据验证完成后再放行。

## 4. 手机出口断开

手机出口丢失后，程序先阻断本来应走代理的流量、外部 DNS 和 IPv6，再显示一
次处理弹窗。无人处理时可以无限期保持阻断。

- **继续阻断**：维持安全阻断；网络状态不变时不重复弹窗。
- **本次允许走校园网**：经过第二次风险确认后，仅在当前这次断网期间允许代理、
  外部 DNS 和 IPv6 使用校园出口。校园网络可能观察这些流量。
- **打开网络设置**：打开 Windows 网络设置，不改变当前阻断状态。

手机出口恢复后，本次校园授权会自动撤销并重新切回手机。若需要重新处理当前
阻断，可从托盘菜单选择“处理阻断状态”。频繁变化时程序可能等待 5 至 10 秒
冷却，但不会在冷却期间乐观放行敏感流量。

## 5. 退出、崩溃与恢复

只有从托盘选择“退出应用”并确认，才会结束保护会话。程序会先恢复会话开始前
的 DNS、核心和受管临时状态，再退出。App 被强制结束时，Windows 服务会在租约
失效后执行同类恢复；服务异常重启时会先读取持久恢复日志，再接受新会话。

若自动恢复没有完成，从管理员终端运行安装目录中的维护工具：

```powershell
& "$env:ProgramFiles\DuskFlowFence\Maintenance\DuskFlowFence.Maintenance.exe" status --json
& "$env:ProgramFiles\DuskFlowFence\Maintenance\DuskFlowFence.Maintenance.exe" restore --json
& "$env:ProgramFiles\DuskFlowFence\Maintenance\DuskFlowFence.Maintenance.exe" verify-clean --json
```

`verify-clean` 返回非零时不要删除恢复日志或手工覆盖安装目录。详细语义见
[维护与离线恢复命令](maintenance-cli.md)。

## 6. 本地验证包中的抓包工具

本地验证构建会另外发布一个**不会安装**的 self-contained 抓包工具：

```text
artifacts\local-validation\0.0.0\output\tools\leak-testing\DuskFlowFence.Tests.Leak.exe
```

工具必须同时读取同一次构建的清单和完整递归 payload，并记录实际 v2rayN 与核心
身份。例如从仓库根目录运行本地开发检查：

```powershell
$validationRoot = (Resolve-Path 'artifacts\local-validation\0.0.0').Path
$tool = Join-Path $validationRoot 'output\tools\leak-testing\DuskFlowFence.Tests.Leak.exe'

& $tool capture `
  --build-manifest (Join-Path $validationRoot 'output\local-validation-manifest.json') `
  --payload-root (Join-Path $validationRoot 'payload') `
  --v2rayn-exe 'C:\path\to\v2rayN.exe' `
  --v2rayn-version 7.23.4 `
  --core-exe 'C:\path\to\xray.exe' `
  --core-kind xray `
  --core-version '<xray version 输出的版本号>' `
  --output-dir 'D:\dff-evidence' `
  --campus-component <校园NIC-ID> `
  --mobile-component <手机NIC-ID> `
  --seconds 45 `
  --campus-source <校园IPv4> `
  --mobile-source <手机IPv4> `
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

每个接口的 `--campus-source` / `--mobile-source` 必须覆盖该硬件接口当前全部
IPv4 与非 link-local IPv6；虚拟/TUN 网卡不能充当物理出口。临时授权证据分别使用
`--expect-campus-proxy` 与 `--expect-campus-doh`。`--core-kind` 按实际核心使用 `xray` 或 `sing-box`，`--core-version` 填写对应核心
`version` 命令显示的版本号。请勿在公开 issue 或诊断包中
上传订阅 URL、节点凭据、校园账号或可识别个人的完整网络拓扑。完整场景见
[发布前验收矩阵](acceptance-test-matrix.md)。

正式发布证据必须改用
`artifacts\release-candidates\<版本>\candidate-manifest.json`、同目录 `payload`
和候选自带的冻结工具；本地验证 manifest 不能被正式晋升器接受。

## 7. 升级与卸载

应用内更新只提示，不强制安装。正式构建下载后会同时验证资产名、大小、SHA-256、
Windows `WinVerifyTrust` 信任链，以及与构建时固定值一致的叶证书 SPKI SHA-256；
任一项失败都不会进入 UAC。升级或卸载前，安装器会要求服务停止、执行恢复
并验证受管状态已清理；遇到冲突会中止，不会把冲突当作成功。若本机管理员同时
终止服务、禁用服务恢复并阻止重启，自动恢复无法保证。

## 8. 明确边界

DuskFlowFence 旨在防止流量意外回落到错误出口，不承诺抵抗具有管理员或内核权限
的终端管理软件、校园 DPI、任意第三方内嵌 DoH 或恶意管理员。项目采用
GNU AGPL-3.0-only；安全问题请按根目录 `SECURITY.md` 中的方式报告。
