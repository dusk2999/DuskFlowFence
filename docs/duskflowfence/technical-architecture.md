# DuskFlowFence 技术架构

> 让每一种流量走正确的出口

## 1. 文档信息

| 项目 | 内容 |
|---|---|
| 产品名称 | DuskFlowFence |
| 文档类型 | 技术架构与安全设计 |
| 目标版本 | v1.0 |
| 状态 | 与产品需求基线配套 |
| 日期 | 2026-07-13 |
| 目标平台 | Windows 11 x64 |
| 许可证 | AGPL-3.0-only |

本文档只实现本轮确认的 DuskFlowFence 需求，不继承仓库中既有 RoutePilot 方案。产品行为以 product-requirements.md 为准；本文档负责说明如何实现这些行为、哪些安全不变量不能被打破，以及哪些技术验证是发布前置条件。

## 2. 架构结论

DuskFlowFence v1 采用以下组合：

1. 由 Windows 后台服务作为唯一的高权限策略写入者；
2. 使用 v2rayN 原生生成配置中的出站接口绑定，约束代理连接优先使用手机出口；
3. 将 v2rayN 判定为直连的流量转交给本机独立的 Direct Relay，由它按当前策略选择校园或手机接口；
4. 使用本机 DNS Broker 统一处理校园内部 DNS 和外部 DoH；
5. 使用 Windows Filtering Platform 动态过滤器作为泄漏防线；
6. 使用事务日志、租约和 Windows 服务恢复实现退出、崩溃与重启后的回滚；
7. 不安装自定义内核驱动，不修改持久订阅或节点资料。

这里必须区分两种失败语义：

- 保护会话仍然有效时，敏感流量失败关闭：无法证明安全就阻断；
- 用户明确退出、UI 会话异常结束或服务进入恢复模式时，撤销 DuskFlowFence 的全部临时状态，恢复应用启动前网络。恢复后 v2rayN 可能按原系统路由使用校园网，这是已经确认的产品行为。

## 3. 为什么不能只改路由表

仅修改 Windows 默认路由或接口跃点不能满足需求，原因包括：

- v2rayN TUN 核心同时产生直连出站和代理节点出站；
- 两类连接可能来自同一个 xray 或 sing-box 进程；
- 只按进程阻断校园接口会同时阻断需要走校园网的直连流量；
- 只按代理节点 IP 阻断会在节点切换、域名解析或新端点出现时留下竞态窗口；
- WiFi、有线和 USB/RNDIS 只表示物理类型，不能直接代表校园或手机角色；
- DNS 和 IPv6 有独立的泄漏路径，不能由 IPv4 默认路由间接保证。

因此，架构把“决策”和“连接进程身份”拆开：

| 流量类型 | 实际建立外部连接的组件 | 正常出口 |
|---|---|---|
| v2rayN 代理出站 | xray 或 sing-box | 手机 |
| v2rayN 直连出站 | DuskFlowFence Direct Relay | 校园或按健康状态改走手机 |
| 外部 DNS | DuskFlowFence DNS Broker | 手机 DoH |
| 校园内部 DNS | DuskFlowFence DNS Broker | 校园 DNS |
| IPv6 | 核心或 Direct Relay | 手机；仅临时授权后允许校园 |

独立进程身份使 WFP 能分别约束核心、Direct Relay 和 DNS Broker，而不需要解析加密载荷或安装内核驱动。

## 4. 技术栈

| 层 | 选择 |
|---|---|
| 语言与运行时 | C#、.NET 10 LTS |
| 桌面 UI | WPF |
| 后台服务 | .NET Generic Host Windows Service |
| IPC | 本机命名管道，版本化消息 |
| 网络枚举 | Windows IP Helper API、WLAN API、Network List Manager |
| 路由查询 | GetBestRoute2、GetAdaptersAddresses |
| 变化通知 | NotifyRouteChange2、接口与地址变化通知、WLAN 通知 |
| DNS 临时配置 | SetInterfaceDnsSettings |
| 流量约束 | Windows Filtering Platform 用户态管理 API |
| 日志 | 结构化本地日志，默认脱敏 |
| 发布 | self-contained win-x64 安装包 |
| 更新 | GitHub Releases 元数据检查，用户确认后安装 |

选择 .NET 10 的前提是构建机和打包流水线固定 SDK 版本，并生成自包含 x64 包，避免同学电脑缺少运行时。

## 5. 进程与组件

### 5.1 DuskFlowFence.App

普通用户权限运行，负责：

- 主窗口和系统托盘；
- 首次运行向导；
- 展示网络角色、健康、v2rayN、状态和最近原因；
- 展示断线弹窗与风险二次确认；
- 将用户意图通过命名管道发送给服务；
- 保持保护会话租约。

App 不直接修改路由、DNS、WFP 或 v2rayN 运行配置。

### 5.2 DuskFlowFence.Service

以 LocalSystem Windows 服务运行，是唯一策略协调者和高权限写入者，负责：

- 建立不可变网络快照；
- 维护状态机；
- 分类接口并执行健康检查；
- 生成 PolicySnapshot；
- 原子更新 WFP 过滤器；
- 启停受限子进程；
- 调用 v2rayN 版本适配器；
- 写入恢复事务日志；
- 在 UI 租约丢失、异常和启动恢复时执行回滚。

服务内任何未处理异常都必须先触发统一恢复路径。策略模块不得各自直接写系统状态。

### 5.3 DuskFlowFence.DirectRelay

独立的低权限子进程，只监听回环地址上的随机端口，并使用每次会话随机凭据。它实现受限的 SOCKS5 TCP CONNECT 和 UDP ASSOCIATE，负责承接 v2rayN 的 direct 出站。

Direct Relay 根据服务下发的只读策略选择出口：

- IPv6：优先走手机；只有临时授权时才可走校园；
- 校园内部 IPv4 目标：校园接口；
- 公网 IPv4 直连：校园公网健康时走校园，否则走手机；
- 已知 DNS 端点：走手机；
- 手机不可用且未授权时：拒绝 IPv6 和需要手机的目标；
- 临时授权有效时：允许上述流量使用校园接口。

每个外发套接字都显式绑定接口索引或该接口的源地址。不得依赖系统默认路由作为安全决策。

Direct Relay 由服务放入 kill-on-close Job Object。服务退出时，子进程不能继续持有旧策略运行。

### 5.4 DuskFlowFence.DnsBroker

独立的低权限子进程，只监听回环地址，负责：

- 接收 Windows DNS Client 和 v2rayN 核心转交的 DNS 请求；
- 将校园内部后缀发送到校园 DHCP 提供的 DNS；
- 将外部请求通过用户选择的 DoH 发送到手机出口；
- 处理 DoH 引导地址、缓存、超时和负缓存；
- 在无手机且未授权时对外部请求返回 SERVFAIL；
- 临时校园授权后，允许 DoH 经校园出口；
- 不做明文公网 DNS 回退。

DNS Broker 与 Direct Relay 必须使用不同可执行文件，以便 WFP 按应用身份实施不同规则。

### 5.5 DuskFlowFence.Policy

纯业务逻辑库，不调用 Windows API。输入为事实快照，输出为不可变 PolicySnapshot：

- CampusInterfaces；
- SafeMobileInterfaces；
- SelectedMobileInterface；
- CampusPresence；
- CampusPublicHealth；
- MobilePublicHealth；
- V2rayNStatus；
- NodeHealth；
- UserOverrideLease；
- ConflictSet；
- 目标状态与流量矩阵；
- 需要应用的 WFP、DNS、Relay 和核心配置动作。

同一输入必须得到同一输出，便于属性测试和故障复现。

### 5.6 DuskFlowFence.Network.Windows

封装 Windows 网络 API：

- 接口 LUID、IfIndex、GUID、名称、类型和地址；
- SSID、WLAN Profile 和连接状态；
- DHCP DNS、DNS 后缀、网关；
- 路由选择和源地址选择；
- WFP 会话与事务；
- DNS 接口设置；
- 睡眠、恢复和网络变化通知。

上层不得直接使用友好名称作为稳定标识。持久标识优先使用接口 GUID；运行期过滤使用 LUID 或 IfIndex。

### 5.7 DuskFlowFence.V2rayN

按 v2rayN 版本、核心类型和配置格式提供显式适配器：

- 发现安装版或便携版目录；
- 识别 guiNConfig.json、活动节点、核心类型和 TUN 状态；
- 读取生成的 config.json；
- 解析而不记录节点秘密；
- 创建运行期补丁副本；
- 验证配置；
- 协调核心重载；
- 监控节点切换和订阅更新；
- 回滚到由 v2rayN 自身重新生成的原始运行配置。

不允许存在“通用猜测适配器”。未知版本只能进入 ConflictBlocked。

### 5.8 DuskFlowFence.Update

普通用户上下文检查 GitHub Releases。后台服务不访问 GitHub，不自动安装，不绕过用户确认。

## 6. 权限边界

### 6.1 命名管道

服务创建仅本机可访问的命名管道。ACL 允许：

- LocalSystem；
- 当前交互用户 SID；
- 本机 Administrators。

不授予 Everyone 或网络身份。首次握手包含：

- 协议版本；
- App 文件签名或安装路径校验结果；
- 当前用户 SID；
- 随机 challenge；
- 会话 nonce。

每条写操作都携带会话 nonce 和单调递增序号，防止旧 UI 重放命令。

### 6.2 UI 租约

用户启动保护后，App 每 2 秒续租。服务默认在连续 3 次心跳缺失后认为 UI 会话异常结束，并立即进入 Recovering。

以下行为不终止租约：

- 关闭主窗口；
- 最小化到托盘；
- 锁屏；
- 快速用户切换期间的短暂 UI 挂起。

托盘进程被任务管理器结束、App 崩溃或用户明确退出会终止租约。锁屏和睡眠使用独立系统事件判断，避免误回滚。

### 6.3 服务与子进程

Service 保持高权限，但 Direct Relay 和 DNS Broker 使用受限令牌运行：

- 不具有管理员组启用权限；
- 不能写 Program Files；
- 只能读取服务创建的会话配置；
- 会话配置 ACL 只允许 System 和对应子进程身份；
- 退出时销毁临时凭据。

## 7. 事实模型

### 7.1 InterfaceSnapshot

每个接口至少记录：

- InterfaceGuid；
- InterfaceLuid；
- IfIndex v4 与 v6；
- FriendlyName；
- AdapterDescription；
- MediaType；
- OperationalStatus；
- SSID；
- IPv4、IPv6、网关和路由；
- DHCP DNS 和 DNS 后缀；
- 是否存在默认路由；
- 当前 Windows 网络配置文件；
- 校园证据；
- 手机证据；
- 用户记忆角色；
- 公网健康结果；
- 最近变化时间。

### 7.2 CampusEvidence

校园证据按强到弱排序：

1. 用户明确将该接口记为校园；
2. 从该接口定向探测默认校园地址成功；
3. WiFi SSID 等于 aygxy；
4. 其他已保存校园指纹。

默认校园检测 URL 为 http://172.16.206.150/cas/login.action。实际接口探测提取主机 172.16.206.150，并从指定接口发送 ICMP Echo。完整 URL用于向导展示和打开登录页。

探测失败只表示没有获得该项正证据，不能单独证明接口不是校园网。校园正证据始终覆盖“WiFi 看起来像手机”或“RNDIS 看起来像手机”等启发式判断。

### 7.3 MobileEvidence

候选手机出口包括：

- 已连接且 SSID 不为 aygxy 的 WiFi；
- USB/RNDIS、手机网络共享或用户已记忆为手机的接口；
- 用户手动指定的其他安全出口。

候选接口只有同时满足以下条件才进入 SafeMobileInterfaces：

- 没有校园正证据；
- 不是 TUN、Loopback、Hyper-V 内部网络或已知 VPN 虚拟接口；
- 链路存在；
- 定向公网健康检查成功；
- 未被用户标记为校园或忽略。

无法确定时分类为 Unknown，不得自动作为手机出口。

### 7.4 稳定标识与记忆

用户记忆不只保存友好名称。建议指纹包含：

- InterfaceGuid；
- PnP Instance ID 的哈希；
- MAC 地址的哈希；
- 媒体类型；
- WiFi SSID；
- DHCP 网关前缀；
- 用户指定角色。

MAC、网关等信息只在本机配置中保存，默认日志不输出。设备更换或指纹冲突时重新询问。

## 8. 健康检查

### 8.1 四类健康必须分开

| 健康项 | 含义 | 不得替代 |
|---|---|---|
| LinkHealth | 网卡和链路存在 | 不能证明有公网 |
| CampusPresence | 该接口连接校园内部网络 | 不能证明已完成门户认证 |
| PublicHealth | 该接口可访问公网 | 不能证明代理节点可用 |
| NodeHealth | 当前代理节点和核心可工作 | 不能证明手机出口本身健康 |

### 8.2 定向探测

所有决定接口角色或健康的探测都必须显式指定接口或源地址。禁止用普通 Ping、普通 HttpClient 或系统默认路由的结果替代按接口探测。

建议探测集合：

- CampusPresence：对校园检测主机发 ICMP Echo；
- CampusPublicHealth：对两个独立 HTTPS 204 或小响应端点发起定向连接；
- MobilePublicHealth：同样的多端点定向连接；
- NodeHealth：观察核心监听、日志和经代理的最小连通性测试；
- DNSHealth：经 DNS Broker 对独立域名执行 DoH 查询。

公网健康至少采用两个不同自治网络或服务提供者的端点。单个端点失败不能立即判定出口失效。

### 8.3 抖动与冷却

- 任何失去安全证明的事件立即进入阻断，不等待冷却；
- 恢复至少需要连续两次成功或一段稳定窗口；
- 默认冷却 8 秒，可配置为 5 至 10 秒；
- 冷却只抑制重复弹窗和频繁重新启用；
- 手机从失效转为健康时立即撤销校园临时授权，然后在验证完成后恢复使用手机；
- 同一次手机中断期间校园自身抖动不撤销临时授权。

## 9. 策略矩阵

| 情况 | 校园内部 | 公网直连 IPv4 | 代理及节点 | 外部 DNS | IPv6 |
|---|---|---|---|---|---|
| 校园公网健康，手机健康 | 校园 | 校园 | 手机 | 手机 DoH | 手机 |
| 校园门户未认证，手机健康 | 校园 | 手机 | 手机 | 手机 DoH | 手机 |
| 手机全部失效，未授权 | 校园 | 校园，若校园公网可用 | 阻断 | SERVFAIL | 全部阻断 |
| 手机全部失效，已临时授权 | 校园 | 校园 | 校园 | 校园上的 DoH | 校园 |
| 手机健康，代理节点故障 | 校园 | 依校园公网健康选择 | 阻断 | 手机 DoH | 手机 |
| 接口未知或存在其他 TUN | 校园可保留 | 按已证明安全的路径 | 阻断 | 阻断外部 | 阻断 |
| 未检测到校园 | 恢复基线 | Windows 原行为 | v2rayN 原行为 | Windows 原行为 | Windows 原行为 |
| v2rayN 未运行或 TUN 关闭 | 恢复基线 | Windows 原行为 | 不适用 | Windows 原行为 | Windows 原行为 |

“公网直连 IPv4 走校园”只表示 v2rayN 已经判定为 direct 的 IPv4 流量。DuskFlowFence 不重新决定百度、Google 等域名应当直连还是代理。

在“手机全部失效、未授权”状态中，公网直连 IPv4 的校园出口仍存在，但外部 DNS 失败关闭。因此只有已有连接、DNS 缓存命中或直接 IP 访问能够继续；需要新外部解析的直连请求会失败。实现和 UI 必须区分“出口允许”与“域名一定可用”。

矩阵中的 IPv6 列优先于其他目标分类：即使目标属于校园内部，只要它是非链路控制 IPv6，正常保护状态下仍只能走手机，未授权断线时仍要阻断。

## 10. 顶层状态机

| 状态 | 含义 | 敏感流量 |
|---|---|---|
| Idle | 没有活动保护会话 | 不干预 |
| Observing | UI 已连接，但无校园、无 v2rayN 或 TUN 关闭 | 不干预并显示等待 |
| Arming | 正在建立防线、补丁和验证 | 阻断 |
| Protected | 校园与手机分流已验证 | 只允许手机出口 |
| CampusPublicDegraded | 校园存在但公网不可用 | 直连公网也改走手机 |
| MobileLostBlocked | 没有合格手机出口 | 无限期阻断 |
| CampusOverride | 用户对本次手机中断授权 | 允许校园出口并高风险显示 |
| NodeFaultBlocked | 手机健康但节点或核心故障 | 代理阻断，不提供校园兜底 |
| ConflictBlocked | 未知配置、其他 TUN 或无法证明安全 | 阻断 |
| Recovering | 正在恢复启动前状态 | 先保持守卫，完成后撤销 |

### 10.1 关键转换

1. Observing 检测到校园、v2rayN TUN 和合格手机后进入 Arming。
2. Arming 只有在配置、DNS、WFP、Relay 和探测全部验证后进入 Protected。
3. Protected 失去所有手机出口时立即进入 MobileLostBlocked，再通知 UI。
4. MobileLostBlocked 收到二次确认后的授权才进入 CampusOverride。
5. CampusOverride 检测到任一合格手机恢复时立即撤销授权并进入 Arming。
6. 手机健康而节点失败时进入 NodeFaultBlocked，不触发校园授权弹窗。
7. 发现未知 TUN、未支持版本或配置漂移时进入 ConflictBlocked。
8. 校园证据消失、TUN 关闭、UI 租约结束或用户退出时进入 Recovering。
9. Recovering 完成后进入 Observing 或 Idle。

### 10.2 弹窗去重

MobileLostBlocked 为每次手机中断生成 OutageId。一个 OutageId 最多自动弹窗一次。

以下情况产生新的弹窗机会：

- 手机恢复健康后再次失效，产生新 OutageId；
- 用户点击托盘“处理阻断状态”；
- 用户主动撤销之前的选择后要求重新处理。

关闭弹窗或选择“继续阻断”只记录本次 OutageId 已处理，不改变阻断状态。

## 11. 安全不变量

以下不变量在设计评审和测试中使用固定编号：

### INV-01

保护会话有效、校园被检测到且没有临时授权时，xray 和 sing-box 核心不能在任何校园接口建立外部连接。

### INV-02

Protected 状态下，代理出站必须显式绑定 SelectedMobileInterface；不存在 SelectedMobileInterface 时不得启用代理。

### INV-03

Direct Relay 只有在策略允许时才可从校园接口建立公网 IPv4 连接。

### INV-04

没有手机且没有临时授权时，任何 DuskFlowFence 管理的 IPv6 外发都必须失败。

### INV-05

外部 DNS 不得降级为校园明文 DNS。内部 DNS 只能发送到当前校园接口提供或用户指定的校园 DNS 地址。

### INV-06

新节点、新核心进程、新生成配置和睡眠恢复都必须先经过 Arming 阻断，再经过验证放行。

### INV-07

校园临时授权只属于一个 MobileOutageEpoch；任一手机出口恢复健康就使该授权失效。

### INV-08

无法识别接口、核心拓扑、版本或配置时，策略输出不得包含敏感流量放行动作。

### INV-09

任何持久系统修改都必须有恢复日志；没有成功落盘恢复记录前不得实施修改。

### INV-10

显式退出或异常恢复完成后，系统 DNS、路由、接口设置、WFP 对象和 v2rayN 运行行为必须回到会话前状态。

## 12. 保护事务

### 12.1 启用顺序

服务严格按以下顺序执行：

1. 获取单实例全局锁；
2. 检查是否存在未完成恢复日志；
3. 如有，先执行恢复，不能直接覆盖旧日志；
4. 采集 DNS、路由、接口、v2rayN 和进程基线；
5. 将基线与事务阶段安全写入 ProgramData；
6. 打开 WFP 动态会话；
7. 安装 Arming 守卫，阻断核心经校园接口外发；
8. 启动 DNS Broker 和 Direct Relay；
9. 生成 v2rayN 运行配置补丁；
10. 验证补丁并协调核心重载；
11. 临时设置 DNS；
12. 执行接口定向泄漏自测；
13. 原子切换为目标 WFP 规则集；
14. 提交 Active 状态；
15. 通知 UI 已保护。

步骤 7 必须早于任何核心配置或核心进程变化。任一步失败都进入 Recovering 或 ConflictBlocked，不能跳过验证继续工作。

### 12.2 状态写入方式

恢复日志采用小型追加式事务记录，至少包含：

- TransactionId；
- SessionNonce；
- 当前阶段；
- 修改前 DNS 快照；
- 修改前非持久路由和接口参数；
- v2rayN 路径、版本、核心类型和原生成配置哈希；
- DuskFlowFence 生成文件路径与哈希；
- 已创建的子进程和 WFP 会话标识；
- 是否需要 v2rayN 重新生成配置；
- 最后一次成功写入时间。

不在恢复日志保存完整 v2rayN 配置，因为其中可能包含 UUID、密码和订阅秘密。回滚时由兼容适配器要求 v2rayN 从自身持久配置重新生成原始运行配置。

文件先写临时文件、刷新到磁盘，再使用同卷原子替换。ACL 只允许 System 和 Administrators。

### 12.3 策略更新顺序

网络变化时不直接修改活动对象，而是：

1. 计算新的 PolicySnapshot；
2. 验证其满足 INV-01 至 INV-10；
3. 先收紧 WFP；
4. 更新 Relay 和 DNS Broker 的策略代次；
5. 更新核心运行配置；
6. 进行定向验证；
7. 最后放宽新策略允许的路径。

任何组件回复的策略代次不是当前 Generation 时，服务都拒绝放宽。

## 13. Direct Relay 设计

### 13.1 引入 Relay 的原因

当前标准 TUN 配置中，直连和代理连接可能由同一个核心进程发起。WFP 的普通用户态过滤条件能识别应用、接口、地址和端口，但不能识别 Xray 或 sing-box 内部的 outbound tag。

如果只阻断核心经校园外发，直连也会失效；如果只阻断当前节点 IP，节点切换会出现端点发现竞态。因此 v1 使用 Direct Relay：

- 核心进程在校园接口上始终被阻断；
- proxy outbound 原生绑定手机；
- direct outbound 指向回环 Direct Relay；
- Relay 使用独立进程身份并按策略绑定校园或手机。

这使节点切换期间即便出现未补丁核心，新连接也只能在手机出口成功，或被阻断，不能从校园出口抢跑。

### 13.2 协议

v1 选择只对回环开放的 SOCKS5：

- TCP CONNECT；
- UDP ASSOCIATE；
- IPv4、IPv6 和域名地址类型；
- 用户名和随机高熵密码；
- 每个保护会话随机端口；
- 最大并发、空闲超时和数据报大小限制。

不开放 LAN 监听，不接受无认证连接，不提供通用系统代理设置。

### 13.3 域名处理

收到域名目标时，Relay 不调用 Windows 默认 DNS。它向 DNS Broker 发起内部 IPC 查询：

- 校园内部域名由校园 DNS 解析；
- 外部域名由手机 DoH 解析；
- 返回地址仍按 IPv4、IPv6和目标分类选择接口。

如果 v2rayN 已经传入 IP，Relay 直接使用该 IP，但仍应用 IPv6、已知 DNS 端点和校园内部网段规则。

### 13.4 套接字绑定

每个连接在 connect 或 sendto 前完成：

- 选择 InterfaceLuid 和 IfIndex；
- 使用 GetBestRoute2 验证该接口对目标存在路由；
- 选择该接口源地址；
- 设置 IP_UNICAST_IF 或 IPV6_UNICAST_IF；
- 必要时绑定源地址；
- 连接后用 getsockname 和路由查询复核。

复核结果不符合 PolicySnapshot 时立即关闭套接字并报告服务。

### 13.5 校园公网失效

CampusPublicHealth 失效但 CampusPresence 仍为真时：

- 校园内部网段仍绑定校园；
- 其他 direct IPv4 绑定手机；
- WFP 同时阻止 Direct Relay 经校园访问校园内部前缀之外的地址；
- 登录页 IP 和已配置校园内部前缀继续从校园可达。

## 14. v2rayN 集成

### 14.1 支持矩阵

首版只支持经过回归测试的 v2rayN 7.x 版本和标准 TUN 拓扑。当前精确兼容基线为 v2rayN 7.23.4；最终安装包使用 allowlist，而不是简单比较“版本大于等于”。

每个 allowlist 项记录：

- v2rayN 文件版本；
- guiNConfig.json schema 指纹；
- Xray 或 sing-box 生成配置 schema；
- 核心可执行文件路径规则；
- TUN 入站结构；
- direct、proxy、dns outbound 识别规则；
- 配置校验命令；
- 重载和恢复机制；
- 已通过的 AT 场景。

版本在范围外即使格式看似相同也只显示兼容提示，不自动启用保护。

### 14.2 不修改的内容

DuskFlowFence 不修改：

- 订阅 URL 或订阅内容；
- 节点地址、端口、UUID、密码或证书；
- 路由规则订阅；
- 用户原本的持久 TUN 选项；
- v2rayN 的更新设置。

所有变换只发生在为本次保护会话创建的运行配置副本中。

### 14.3 Xray 变换

适配器对识别出的标准配置执行结构化 JSON 变换：

1. 保留全部 routing rules 及其顺序；
2. 将原 freedom/direct outbound 替换为指向本机 Direct Relay 的 SOCKS outbound；
3. 为所有真实代理 outbound 设置 streamSettings.sockopt.interface 为手机接口名；
4. 将 DNS 请求指向本机 DNS Broker；
5. 保留 block、dns、loopback 和 dialerProxy 的语义；
6. 正常状态把 TUN autoOutboundsInterface 设为手机接口，作为未识别核心连接的安全默认值；
7. Direct Relay 的回环 outbound 不绑定物理接口，并验证它不会被 autoOutboundsInterface 错误送往物理网络；
8. 不在日志输出 outbound settings 内容。

如果存在未知的 freedom 派生、复杂 dialerProxy、pre-socks、StrictRoute 特殊拓扑或多个无法判定角色的出站，首版进入 ConflictBlocked。

### 14.4 sing-box 变换

适配器执行：

1. 保留 route.rules 及 final 语义；
2. 将 direct outbound 替换为指向 Direct Relay 的 SOCKS outbound；
3. 为真实代理 outbound 设置 bind_interface 为手机接口名；
4. 将 DNS server 指向 DNS Broker；
5. 正常状态把 route.default_interface 设为手机接口，禁止依赖可能变化的 auto_detect_interface 作为安全保证；
6. Direct Relay 的回环 outbound 不设置物理 bind_interface，并验证始终连接回环监听；
7. 保留 block、dns、selector、urltest 和 detour 结构；
8. 对 detour 链逐段验证最终外发接口。

无法证明所有最终外发出站都受约束时进入 ConflictBlocked。

### 14.5 核心控制契约

这是首版最高风险的兼容点。适配器必须提供一个经过真实版本验证的“受监督重载”契约：

1. Arming 守卫已经阻断核心校园外发；
2. 捕获 v2rayN 新生成配置和活动核心身份；
3. 创建补丁副本；
4. 调用对应核心自带的配置校验；
5. 通过 allowlist 版本适配器让核心只使用补丁副本启动或重载；
6. 确认新核心 PID、命令行、配置哈希和监听状态；
7. 执行手机接口定向验证；
8. 才进入 Protected。

每次批准还建立两层与 Service 同寿命的约束：Service 在发送批准前把已认证的 CoreShim 放入 `KILL_ON_JOB_CLOSE` Job Object，实际核心作为非 breakaway 子进程继承该 Job；批准命名管道在核心完整寿命内保持打开，管道断开会取消 CoreShim 自己的子 Job。这样 Service 停止或崩溃时，代理核心不会在动态 WFP 对象消失后继续独立运行。Job 绑定失败、批准管道名称被预占或寿命信号丢失都按失败关闭处理。

不得用文件监视器“看到 config.json 后尽快修改”作为安全机制，因为文件事件与核心启动之间存在竞态。也不得用 UI Automation 点击 v2rayN 菜单作为发布方案。

如果当前 v2rayN 版本没有可靠的受监督重载入口，必须先实现并验证兼容桥接，或将该版本标记为不支持。此项是 P0 可行性门槛。

### 14.6 节点切换

检测来源包括：

- v2rayN 活动配置文件哈希变化；
- 生成配置原子替换；
- 核心 PID 或命令行变化；
- 当前节点服务器端点集合变化。

任一来源变化立即：

1. 将 Generation 加一；
2. 切换为 Arming 广域阻断；
3. 使旧 Relay 与 DNS 策略代次失效；
4. 解析和验证新配置；
5. 重新绑定并重载；
6. 通过抓取连接接口和主动测试后放行。

短暂断流是预期行为，不做校园兜底。

### 14.7 辅助流量

v2rayN GUI 发起的订阅更新、GeoIP 更新和应用更新不属于强制手机出口范围。若它们使用与受保护核心不同的进程，DuskFlowFence 不拦截。

若某个 v2rayN 版本使用同一个受保护核心执行测速或更新，安全不变量优先，该辅助操作可能改走手机或暂时失败。UI 应解释原因，不为辅助功能放宽核心校园规则。

## 15. DNS 架构

### 15.1 查询分类

DNS Broker 依次判断：

1. 精确配置的校园内部域名；
2. 校园接口 DHCP 下发的连接专用 DNS 后缀；
3. 用户配置的内部后缀；
4. 其他全部视为外部域名。

后缀匹配按 DNS 标签边界执行。例如 example.edu.cn 可以匹配 a.example.edu.cn，但不能匹配 fakeexample.edu.cn。

### 15.2 校园内部 DNS

服务在改写 DNS 前记录各校园接口的原始 DNS 服务器。DNS Broker 对内部请求：

- 只发送到当前校园接口对应的原始校园 DNS；
- 套接字绑定该校园接口；
- 不转发到手机 DoH，除非用户将该域名从内部列表删除；
- 超时后返回失败，不把内部域名发送到外部解析器。

### 15.3 外部 DoH

每个 DoH 配置包含：

- HTTPS URI；
- 可选 bootstrap IPv4 和 IPv6 地址；
- TLS 主机名；
- 证书校验要求；
- 查询超时；
- 是否启用缓存。

首版使用 HTTP/2 over TLS，不启用明文回退。DoH 连接套接字由 DNS Broker 显式绑定手机接口。

若 URI 使用域名且没有可用缓存或 bootstrap 地址，Broker 只允许经手机接口的引导 DNS 解析；不得调用可能走校园的系统默认解析。向导内置的推荐配置应携带经过维护的 bootstrap 机制。

### 15.4 Windows 与 TUN 接入

激活时：

1. 记录所有将被修改接口的完整 DNS 设置；
2. 启动并自检 DNS Broker；
3. 使用 SetInterfaceDnsSettings 将相关接口临时指向回环 Broker；
4. 在 v2rayN 运行配置副本中将 TUN DNS 劫持目标指向 Broker；
5. 检查不存在 DNS 回环；
6. 用校园内部域名和外部测试域名分别验证出口。

恢复时按记录的 NameServer、SearchList、注册标志和加密 DNS 属性精确还原，不把 DHCP 配置错误地恢复为静态地址。

### 15.5 DNS 防线

WFP 规则至少约束：

- 核心、Direct Relay 和普通受管 DNS 路径经校园访问 UDP/TCP 53；
- 经校园访问 TCP 853；
- 经校园访问用户配置和内置已知 DoH 端点；
- DNS Broker 经校园访问非校园 DNS 地址。

校园临时授权有效时才放宽对应规则。

### 15.6 明确边界

在不进行 TLS 中间人解密、不安装浏览器扩展、不阻断全部 HTTPS 的前提下，系统无法可靠识别任意应用把未知 DoH 服务伪装在普通 HTTPS 443 流量中的行为。

因此 v1 的可验证保证覆盖：

- Windows DNS Client；
- v2rayN DNS；
- UDP/TCP 53；
- TCP 853；
- 用户配置的 DoH；
- 内置和用户补充的已知 DoH 端点。

未知应用内嵌 DoH 是公开的威胁模型边界。用户可以补充端点；文档和 UI 不得宣称能够识别所有加密 DNS。

## 16. IPv6

### 16.1 正常状态

所有受管 IPv6 连接显式绑定 SelectedMobileInterface。包括：

- v2rayN proxy IPv6 外发；
- v2rayN direct 交给 Relay 后的 IPv6；
- DoH 的 IPv6 连接；
- 节点服务器的 IPv6 地址。

### 16.2 手机失效

MobileLostBlocked 状态：

- 核心经校园 IPv6 被 WFP 阻断；
- Direct Relay 拒绝 IPv6；
- DNS Broker 不返回会导致校园 IPv6 外发的可用路径；
- 已存在的受管 IPv6 连接被终止；
- 不通过删除 IPv6 协议栈或永久禁用网卡实现。

### 16.3 临时授权

CampusOverride 状态可允许 IPv6 使用校园接口，但必须：

- UI 持续显示高风险；
- 规则携带当前 OutageId；
- 手机恢复时先撤销允许，再进行健康验证；
- 不把该选择写成永久偏好。

## 17. WFP 设计

### 17.1 会话

Service 使用 FWPM_SESSION_FLAG_DYNAMIC 打开 WFP 会话，在专用 provider 和 sublayer 下创建过滤器。服务进程非正常结束时，动态对象由系统清理。

所有成组规则使用 WFP transaction 提交，避免出现半套新旧规则。

### 17.2 过滤层

首版使用用户态可管理的 ALE 授权层：

- ALE_AUTH_CONNECT_V4；
- ALE_AUTH_CONNECT_V6；
- 必要时补充 ALE_RESOURCE_ASSIGNMENT 和 DATAGRAM_DATA 测试，但不依赖自定义 callout。

主要条件：

- ALE_APP_ID；
- IP_LOCAL_INTERFACE；
- IP_NEXTHOP_INTERFACE；
- IP_LOCAL_ADDRESS；
- IP_REMOTE_ADDRESS；
- IP_REMOTE_PORT；
- IP_PROTOCOL；
- 地址族。

具体可用条件必须在目标 Windows 11 构建上做能力探测，不能假定所有层支持相同字段。

### 17.3 规则组

#### CoreCampusGuard

对受保护 xray、sing-box 及其已识别子核心先安装接口无关的 IPv4/IPv6 默认阻断，再只为策略当前选中的出口创建更高权重的精确放行。每条放行必须同时匹配核心应用身份、与源地址关联的本地接口 LUID、观测时的精确本地源地址，以及实际出站的 next-hop 接口 LUID；普通状态四项只允许 SelectedMobileInterface，CampusOverride 只允许本次授权对应的 SelectedCampusInterface。源地址、角色或实际下一跳变化时，旧放行不匹配并自动落入默认阻断。这样即使 Windows 启用了 weak-host send，也不能持有手机源地址却从校园下一跳外发。

在守卫提交前预枚举 v2rayN 标准目录中已存在的 Xray 与 sing-box 核心，并同时保护 journal 记录的 CoreShim 槽位和真实核心备份。这样核心类型切换不需要等待进程轮询后才获得第一条阻断规则。核心放行权重低于全局 DNS 和 IPv6 敏感阻断，不能借通用出口放行绕过这些规则；回环流量不匹配物理出口条件，因此仍可访问 Direct Relay 和 DNS Broker。

这是 INV-01 的主要 WFP 保证。

#### RelayGuard

按状态约束 Direct Relay：

- 始终阻断校园接口上的 IPv6；
- 始终阻断校园接口上的 53、853 和已知 DoH 端点，校园内部 DNS 由 DNS Broker 处理；
- CampusPublicDegraded 时，只允许校园内部前缀和登录页目标，阻断其他校园外发；
- MobileLostBlocked 时保留允许的公网直连 IPv4，但敏感目标仍阻断；
- CampusOverride 时按授权放宽。

#### DnsBrokerGuard

- 允许 DNS Broker 经校园访问明确的校园 DNS 地址；
- 未授权时阻断 DNS Broker 经校园访问其他地址；临时授权时也只按配置的精确加密 DNS 端点放行，不产生任意地址放行；
- 允许它经 SelectedMobileInterface 访问 DoH 和手机引导 DNS；
- 无手机未授权时不创建外部允许规则。

#### GlobalCampusIpv6Guard

在 Protected、CampusPublicDegraded、MobileLostBlocked、NodeFaultBlocked 和 ConflictBlocked 状态，对所有应用阻断从 CampusInterfaces 发出的非链路控制 IPv6。只保留 Windows 正常维护链路所必需的邻居发现、路由器发现和明确验证过的链路本地控制流量。

CampusOverride 是唯一可以放宽校园 IPv6 的状态。该规则不能只按 xray、sing-box 或 Relay 进程过滤，否则未经过 TUN 的应用连接仍可能泄漏。

#### GlobalCampusDnsGuard

无论是否处于 CampusOverride，都对所有应用阻断从 CampusInterfaces 发出的 UDP/TCP 53、TCP 853，以及用户配置或内置已知 DoH 端点。更高权重只允许 DNS Broker 访问明确的校园 DNS 地址；CampusOverride 期间再仅为 DNS Broker 增加配置中精确加密 DNS 端点的放行。核心的通用校园出口许可权重低于这些 DNS 阻断，不能覆盖它们。

该规则与 DNS Broker 的分类共同工作：Broker 负责把合法查询送到正确出口，全局规则负责阻止应用绕过 Broker 后回落校园。

#### ServiceProbeGuard

服务不使用用户配置的 External DoH 端点做公网健康探测，也不为该端点创建校园侧放行。Windows 11 的每接口公网健康只读取 `GetNetworkConnectivityHintForInterface` 返回的 NCSI connectivity hint；`InternetAccess` 需要连续两次观测才恢复为健康，API 错误、未知值和启动窗口均保持 Unknown，受限网络立即视为不健康。

唯一主动的接口角色探测是显式绑定待测接口、发往校园检测 IPv4 的 ICMP。ServiceProbeGuard 对活动物理接口上的 Service TCP/UDP 保持零端点放行，回环、TUN 和虚拟接口不进入该组，避免把本机 core 验证误阻断。服务每 5 秒进行一次只读协调，作为 NCSI 恢复滞回、节点健康变化及丢失系统通知的兜底；运行指纹未变化时只刷新健康状态和发布状态，不终止或重建核心与 helper。

系统网络通知到达时，服务重新计算只包含活动物理出口候选的拓扑指纹：接口 StableId、GUID/LUID、介质、链路、SSID、MAC、unicast、网关和默认路由均参与计算，已知虚拟接口和受管 TUN 被排除。只有该物理指纹变化或无法可靠读取时才进入保守路径，先安装接口无关的紧急守卫，再重新观测；仅受管 TUN 地址或进程重启引起的通知只排队普通观察，不能递增环境代次或反过来终止正在执行的安全重配置。Wi-Fi 从手机热点切到 `aygxy`，以及有线/USB 共享地址、网关或链路变化，都必须被判定为物理拓扑变化。

### 17.4 既有连接

状态从允许变为阻断时，单纯添加新连接规则不能终止已有连接。实现必须枚举并终止由受管核心、Relay 或 DNS Broker 建立且出口已不再允许的连接，或重启相应受管子进程与核心。

手机断开、授权撤销和网络角色改变时，先终止旧连接，再报告新状态已生效。

### 17.5 规则权重

同一 sublayer 内使用固定权重层次：

1. 回环和控制通道允许；
2. 精确校园内部 DNS 允许；
3. 精确校园内部前缀允许；
4. 临时授权允许；
5. 全局校园 DNS 和 IPv6 阻断；
6. 应用加接口的阻断；
7. 默认不创建额外允许。

测试必须证明更高权重允许项不会覆盖不相关目标。DuskFlowFence 不修改第三方防火墙规则，也不假定自己的规则能绕过组织级更高权重策略。

## 18. 系统路由与接口设置

### 18.1 原则

优先使用每个出站套接字的接口绑定，而不是修改全局默认路由。原因是：

- 用户要求 Windows 默认流量保持原有行为；
- 全局跃点变化会影响 v2rayN 之外的应用；
- 多个手机出口切换时容易残留；
- 接口绑定更容易验证和回滚。

### 18.2 GetBestRoute2

在 SafeMobileInterfaces 多于一个时：

1. 分别以候选接口 LUID 查询到目标的最佳路由；
2. 排除无有效源地址或无默认路由的接口；
3. 采用 Windows 在合格候选中的最佳结果；
4. 当前出口失败时静默选择下一个合格接口；
5. 只有所有候选都失效才进入 MobileLostBlocked。

这实现“多个安全手机出口时按系统默认选择”，但不会把校园或未知接口混入候选。

### 18.3 临时路由

仅当某个受支持核心无法通过套接字绑定完成必要行为时，才允许添加活动存储中的最小主机路由。每条路由必须：

- 非持久；
- 目标精确；
- 记录原值和创建者；
- 有 WFP 守卫兜底；
- 在恢复阶段删除并验证。

v1 不使用 route -p，不永久修改接口跃点，不删除用户路由。

## 19. 恢复与崩溃

### 19.1 正常退出

用户从托盘选择“退出应用”并完成二次确认后：

1. 服务进入 Recovering；
2. 收紧 WFP，防止回滚中间态泄漏；
3. 停止接收新 Relay 和 DNS 请求；
4. 要求 v2rayN 适配器恢复由 v2rayN 自身生成的原始运行行为；
5. 恢复 DNS、临时路由和接口设置；
6. 验证 Windows DNS 和路由快照；
7. 终止 Relay 与 DNS Broker；
8. 删除 WFP 动态规则；
9. 清除恢复日志；
10. 结束保护会话。

最后一步撤销守卫后，v2rayN 可能按校园默认路由连接，符合已确认需求。

### 19.2 UI 强杀或崩溃

服务检测到租约过期后执行与正常退出相同的恢复，不等待用户确认。它完成恢复后留在 Idle，不立即自动重新启用保护，避免崩溃循环反复改网。

### 19.3 服务内部异常

所有后台任务由 Supervisor 捕获。任何影响策略正确性的异常：

1. 停止放宽动作；
2. 尝试进入 Recovering；
3. 记录脱敏错误和事务阶段；
4. 完成回滚后转为 Idle。

非关键 UI 状态或更新检查异常不应触发网络回滚。

### 19.4 服务进程被终止

安装器配置 Windows Service Recovery：

- 第一次失败立即重启；
- 第二次失败短延迟重启；
- 后续失败保持恢复提示；
- 非正常终止也执行恢复动作。

动态 WFP 对象会随原服务会话消失；Service 持有的 Job Object 同时终止 Relay、DNS Broker、CoreShim 及其实际核心，批准管道断开是核心侧第二道终止信号。子进程 Job 只在恢复完成后的第一次子进程启动时惰性创建；空的恢复清理不得调用 Job API，以免 Job 创建故障抢在 journal 恢复之前终止服务。重启后的服务发现未完成事务日志时，先仅依据 durable journal 安装接口无关的恢复守卫并完成恢复，不在恢复前捕获网络或 v2rayN 运行事实，也不自动重新保护。

DNS 和运行配置等用户态修改不能像动态 WFP 对象一样在进程死亡瞬间自动撤销，因此可能存在服务重启前的短暂网络不可用。发布测试必须测量并限制恢复时间。

用户以管理员身份同时终止服务、禁用服务恢复并阻止其重新启动，超出了普通“应用崩溃或 UI 强杀”的保证范围。安装说明必须如实披露，不能宣称在所有恶意管理员操作下仍能自动恢复。

### 19.5 系统重启

恢复日志位于 ProgramData。服务使用禁用默认配置源的空 Host 构建器启动；在 durable recovery 完成前不读取 `appsettings*.json`、用户机密、环境变量或命令行配置。因此部署目录中的可选配置损坏或被篡改，不能阻止基线恢复。开机时服务在任何保护逻辑之前：

1. 检查不完整事务；
2. 恢复 DNS 和非持久配置；
3. 清理临时文件；
4. 验证不存在 DuskFlowFence WFP 残留；
5. 等待用户 App 建立新会话。

### 19.6 睡眠与恢复

收到挂起事件后先收紧规则并冻结当前 Generation。恢复事件后：

1. 重新枚举所有接口；
2. 废弃旧 LUID、IfIndex 和源地址缓存；
3. 重新分类校园和手机；
4. 重新检查 v2rayN PID、配置和 TUN；
5. 经 Arming 验证后再放行。

## 20. 配置漂移与并发

### 20.1 单写入者

只有 Service 的 Reconciler 能提交系统变更。网络事件、UI 命令、计时器和 v2rayN 文件事件只生成事实，不直接写系统。

### 20.2 Generation

每次事实变化产生单调递增 Generation。耗时探测返回时如果 Generation 已过期，结果被丢弃。

### 20.3 漂移检测

服务定期核对：

- DNS 当前值是否仍是会话期望值；
- WFP 动态会话和过滤器数量；
- Relay 与 DNS Broker PID、端口和策略代次；
- 核心 PID、命令行和配置哈希；
- 接口 LUID 与角色；
- 临时路由。

若用户或其他软件在保护期间修改同一设置，不盲目覆盖：

- 先进入 Arming 或 ConflictBlocked；
- 保存“外部修改”事实；
- 提示冲突；
- 回滚时只撤销能够证明由 DuskFlowFence 创建的对象；
- 对共享 DNS 设置按三方合并规则恢复，避免覆盖用户在会话期间的明确新配置。

### 20.4 三方恢复

对可能被外部修改的设置保留：

- Baseline：会话开始值；
- Applied：DuskFlowFence 写入值；
- Current：恢复时读取值。

规则：

- Current 等于 Applied 时恢复 Baseline；
- Current 等于 Baseline 时无需动作；
- 三者都不同则标记冲突，不静默覆盖 Current，并向用户提供精确修复说明。

AT-17 所要求的“完全恢复”以没有外部并发修改为前提；出现三方冲突时，保护用户的新修改优先于机械覆盖。

## 21. UI 与交互协议

### 21.1 主状态

UI 只展示服务签名的 StatusSnapshot：

- 当前状态；
- 校园接口；
- 选中手机接口；
- 其他候选手机接口；
- v2rayN 版本、TUN 和核心；
- 校园内部和公网健康；
- 手机公网健康；
- 代理节点健康；
- DNS 模式；
- IPv6 出口；
- 临时授权及 OutageId；
- 最近一次状态原因；
- 是否存在恢复或配置冲突。

UI 不自行推断“已安全”。

### 21.2 手机断线弹窗

服务先确认 MobileLostBlocked 已经提交，再发 PromptRequired。弹窗只显示：

- 本次允许走校园网；
- 继续阻断；
- 打开网络设置。

用户选择允许时，UI 展示第二次风险确认，明确代理、外部 DNS 和 IPv6 可能被校园网络观察。确认后服务仍要检查 OutageId 是否当前有效；手机已经恢复则拒绝旧授权。

### 21.3 托盘

托盘菜单至少包含：

- 打开主界面；
- 当前保护摘要；
- 处理阻断状态；
- 撤销本次校园授权；
- 打开网络设置；
- 退出应用。

## 22. 日志与隐私

### 22.1 普通日志

默认记录：

- 时间；
- 状态变化；
- 接口角色及脱敏标识；
- 健康结果类别；
- 规则集 Generation；
- 恢复阶段；
- 错误码。

默认不记录：

- 完整域名；
- 完整公网 IP；
- URL 查询参数；
- v2rayN 配置正文；
- UUID、密码、证书私钥；
- 订阅 URL 或令牌。

### 22.2 详细诊断

用户明确开启后可记录诊断域名和 IP：

- UI 持续显示倒计时；
- 默认 30 分钟自动关闭；
- 不跨重启保持；
- 仍不记录凭据；
- 导出前运行秘密扫描和结构化脱敏。

### 22.3 无遥测

不上传运行日志、网络标识或使用统计。更新检查只读取公开发布元数据，不携带设备唯一标识。

## 23. 安装、升级与卸载

### 23.1 安装

安装器负责：

- 检查 Windows 11 x64；
- 固定安装到 64 位 `Program Files\DuskFlowFence`，不显示可选目录；
- 安装自包含应用文件，显式授予 System/Administrators 完全控制；
- 注册 LocalSystem 服务前递归验证安装树 owner、ACL 和重解析点，普通用户可写或任一路径是 reparse point 时 fail closed；
- 创建 Windows 服务；
- 设置服务恢复；
- 写入防篡改 ACL；
- 注册开机服务和可选登录启动 UI；
- 不预先创建长期 WFP 允许规则；
- 不启用保护，等待首次向导。

服务启动的安装屏障不只等待 SCM `Running`。durable recovery 完成后，只有成功占有受信 IPC `FirstPipeInstance` 才能原子发布受 ACL 保护的 readiness marker；标记包含进程 instance、PID、启动时间、版本和 clean recovery 状态。Maintenance 要求标记与 SCM 当前 PID+启动时间匹配，且该进程身份连续保持 Running 至少 3 秒；旧标记、PID 复用、启动崩溃或 IPC 被抢占都不能通过。

### 23.2 升级

升级前必须：

1. 让服务完成 Recovering；
2. 验证恢复日志为空；
3. 停止服务；
4. 替换文件；
5. 启动服务进入 Idle；
6. 由用户重新建立保护会话。

不得在 Active 事务中热替换网络组件。

### 23.3 卸载

卸载器先调用恢复命令。若服务不可用，使用只包含恢复能力的 Maintenance 工具读取事务日志并恢复 DNS、临时路由和服务对象。

卸载结束必须验证：

- 服务已删除；
- 没有 DuskFlowFence WFP 对象；
- 没有回环 DNS 残留；
- 没有临时配置和凭据；
- 用户日志是否保留由用户选择。

### 23.4 应用内更新

- 默认只提示；
- 用户可忽略任意版本；
- 不强制更新；
- 下载时验证 GitHub Releases 发布元数据中的资产名、大小与 SHA-256 digest；
- 正式构建还通过 Windows `WinVerifyTrust` 验证 Authenticode 信任链，并用固定时间比较叶证书 SPKI SHA-256 与候选构建时嵌入的签名者 pin；
- 启动安装程序前再次验证同一文件；本地验证构建不包含更新源或签名者 pin，因此更新入口保持禁用；
- 不以关闭保护为代价静默安装。

## 24. 威胁模型

### 24.1 需要防止

- 手机热点断开后代理节点连接回落校园；
- 新节点或新核心在补丁前抢先连接校园；
- 外部 DNS 回落校园明文 DNS；
- IPv6 绕过 IPv4 分流；
- 校园 WiFi 与 USB 手机网卡角色互换时误判；
- 未知接口被乐观当作手机；
- 睡眠恢复后使用旧接口索引；
- UI 强杀留下 DNS 或路由修改；
- 配置解析失败后继续放行；
- 日志或诊断包泄露节点秘密。

### 24.2 不承诺防止

- 校园终端管理软件在本机管理员或内核权限下观察流量；
- DPI 根据流量特征推断代理使用；
- 恶意管理员禁用服务和恢复机制；
- 任意未知应用内嵌 DoH；
- 恶意应用直接操作自己的网络栈绕过受支持 TUN；
- v2rayN 未支持的自定义复杂拓扑；
- 隐藏进程、规避学校管理制度或绕过组织终端控制。

产品定位是防止意外出口泄漏，不是反检测工具。

## 25. 测试架构

### 25.1 单元测试

- 接口证据优先级；
- 手机候选选择；
- PolicySnapshot 纯函数；
- OutageId 与临时授权生命周期；
- 冷却和弹窗去重；
- DNS 后缀标签匹配；
- 三方恢复；
- 配置结构化补丁；
- 日志秘密脱敏。

### 25.2 属性测试

对随机事实组合验证：

- 无手机且无授权时不存在敏感允许；
- Unknown 永不进入 SafeMobileInterfaces；
- 任一手机恢复都会使旧授权失效；
- Conflict 状态不产生放宽动作；
- 先收紧后放宽的动作拓扑永不反转；
- 输出的每个允许动作都能追溯到明确证据。

### 25.3 集成测试

使用可替换的 Windows API 边界和临时 WFP provider 测试：

- 规则事务提交与回滚；
- DNS DHCP 与静态设置恢复；
- GetBestRoute2 候选选择；
- WLAN SSID 变化；
- 接口 GUID 不变而 IfIndex 改变；
- Relay TCP、UDP、IPv4、IPv6；
- DNS Broker 内部 DNS 与外部 DoH；
- UI 租约丢失。

### 25.4 真实机泄漏测试

测试机同时在校园接口和手机接口抓包。每个场景至少验证：

- 代理节点 IP 未出现在校园接口；
- 外部 DNS 未出现在校园接口；
- IPv6 未出现在校园接口；
- 校园登录页仍从校园接口访问；
- 直连 IPv4 在期望接口出现；
- 手机断开后的第一个敏感包已经被阻断；
- 节点切换期间没有校园抢跑；
- 退出后基线恢复。

不能只用公网“我的 IP”网页作为验收证据。

正式证据由同一冻结候选工具同时生成两条相互独立的证明链：PktMon 的 ETL/按物理 component 分离的 PCAPNG，以及 Service 从受 ACL 保护的 ProgramData ledger 导出的 `service-evidence.json`。Service 证据必须包含连续的 Begin/Probe/End command cursor、候选 payload 摘要、capture run、策略 generation、精确进程 PID/StartedAt/映像哈希、真实 App IPC 回执与六类主动探针。阻断态只有在 SOCKS CONNECT 或 UDP 数据报已经交给受管 core、但没有校园源外层套接字时，才能记为 `AttemptedUnderBlockingPolicy`；本地监听器缺失、错误 SOCKS 端点或节点故障一律失败。发布治理随后还要用冻结分析器重放 PCAP，确认同一时间窗内校园侧禁止目标为零。

`service-restart-journal-first` 额外把 command cursor 当作持久化 canary：Begin 与重启前 Probe 由旧 Service PID 接收，重启后 Probe 和 End 必须由新 PID 继续接受，序号不可重置、跳号或复用不同哈希；最终 cursor 必须精确落在 End。这样服务重启后的新策略不能用一份与重启前无关的 ledger 冒充连续验收。

### 25.5 故障注入

必须覆盖：

- 在事务每个阶段结束进程；
- WFP 提交失败；
- DNS Broker 崩溃；
- Direct Relay 崩溃；
- v2rayN 重载失败；
- 生成配置被截断；
- 手机接口移除后重新以新 IfIndex 出现；
- 校园门户认证过期；
- 服务连续崩溃；
- 系统在 Active 状态重启；
- 外部软件并发修改 DNS。

## 26. 验收追踪

### 26.1 需求族覆盖

| 需求族 | 架构章节 |
|---|---|
| FR-NET-001 至 FR-NET-008 | 7、8、18 |
| FR-HLT-001 至 FR-HLT-005 | 8、10、20 |
| FR-ROUTE-001 至 FR-ROUTE-006 | 9、10、13、17、18 |
| FR-DNS-001 至 FR-DNS-005 | 15、17 |
| FR-IPV6-001 至 FR-IPV6-003 | 16、17 |
| FR-V2N-001 至 FR-V2N-007 | 10、12、14 |
| FR-PROMPT-001 至 FR-PROMPT-005 | 10.2、21.2、21.3 |
| FR-LIFE-001 至 FR-LIFE-006 | 5、6、12、19、23 |
| FR-PRIV-001 至 FR-PRIV-004 | 22 |
| FR-REL-001 至 FR-REL-003 | 4、23 |
| NFR-001 至 NFR-006 | 11、12、19、20、25 |

### 26.2 验收场景覆盖

| 需求场景 | 主要实现点 | 主要证明 |
|---|---|---|
| AT-01、AT-02 | 角色分类、Direct Relay、核心绑定 | 双接口抓包 |
| AT-03 | SafeMobileInterfaces、GetBestRoute2 | 两手机出口切换测试 |
| AT-04、AT-05 | MobileLostBlocked、OutageId | 首包阻断和弹窗记录 |
| AT-06、AT-07 | CampusOverride、授权 epoch | 授权撤销抓包 |
| AT-08 | NodeHealth 独立维度 | 节点故障注入 |
| AT-09 | CampusPublicDegraded | 门户断开测试 |
| AT-10 | Arming、CoreCampusGuard、受监督重载 | 节点切换校园抓包 |
| AT-11 | DNS Broker、DnsBrokerGuard | 53、853、DoH 抓包 |
| AT-12 | RelayGuard、CoreCampusGuard v6 | 双接口 IPv6 抓包 |
| AT-13 | Observing、Recovering | TUN 开关测试 |
| AT-14 | ConflictBlocked | 第二 TUN 注入 |
| AT-15 | UI 租约 | 任务管理器强杀 |
| AT-16 | 恢复日志、SCM Recovery | 服务故障注入 |
| AT-17 | 事务回滚 | 前后系统快照比较 |
| AT-18 | CampusPresence 门控 | 非校园网络测试 |
| AT-19 | Unknown 与用户记忆 | 新网卡测试 |
| AT-20 | 版本 allowlist | 未知 schema 测试 |

## 27. 建议解决方案结构

| 项目 | 职责 |
|---|---|
| DuskFlowFence.App | WPF 主界面、托盘、向导、弹窗 |
| DuskFlowFence.Service | Windows 服务、协调器、恢复 |
| DuskFlowFence.Domain | 事实、策略、状态机、不变量 |
| DuskFlowFence.Network.Abstractions | 网络能力接口 |
| DuskFlowFence.Network.Windows | IP Helper、WLAN、WFP、DNS |
| DuskFlowFence.DirectRelay | 受限 SOCKS5 直连中继 |
| DuskFlowFence.DnsBroker | Split DNS 与 DoH |
| DuskFlowFence.V2rayN.Abstractions | 核心集成契约 |
| DuskFlowFence.V2rayN.V7 | 受支持 v2rayN 7.x 适配器 |
| DuskFlowFence.Update | 更新检查与清单验证 |
| DuskFlowFence.Maintenance | 安装、卸载和离线恢复工具 |
| DuskFlowFence.Tests.Unit | 纯逻辑与属性测试 |
| DuskFlowFence.Tests.Integration | Windows API、Relay、DNS 集成测试 |
| DuskFlowFence.Tests.Leak | 双接口抓包和故障注入工具 |

项目之间遵守：

- Domain 不依赖 Windows、WPF 或 v2rayN；
- App 不引用 Network.Windows 写入实现；
- DirectRelay 和 DnsBroker 不读取用户 UI 配置；
- Service 只通过适配器接口访问 v2rayN；
- 测试可以替换时钟、探测器和系统写入器。

## 28. 实施阶段

### Phase 0：可行性闸门

在写完整 UI 前完成：

1. 目标 v2rayN 版本的受监督核心重载；
2. Xray 和 sing-box direct outbound 到 Relay 的补丁；
3. proxy 出站接口绑定；
4. WFP CoreCampusGuard；
5. 节点切换双接口抓包；
6. TCP 和 UDP Relay 原型；
7. 服务崩溃后的事务恢复原型。

任一项不能可靠实现，就回到架构评审，不能用时间竞态或“通常够快”替代。

### Phase 1：网络事实与策略

- 接口枚举和角色分类；
- 定向校园 ICMP 探测、每接口 NCSI 健康提示和周期协调；
- 纯状态机；
- 多手机出口选择；
- 未知网卡记忆；
- 单元和属性测试。

### Phase 2：执行层

- WFP 动态规则；
- Direct Relay；
- DNS Broker；
- IPv6；
- DNS 和路由事务日志；
- 睡眠恢复。

### Phase 3：产品层

- WPF 主界面和托盘；
- 首次向导；
- 弹窗与二次确认；
- 设置和诊断导出；
- 中文使用说明。

### Phase 4：发布

- 安装、升级、卸载；
- GitHub Releases 更新；
- x64 自包含构建；
- 全部 AT 场景；
- AGPL-3.0-only 与源代码发布；
- 真实校园和手机组合测试。

## 29. 风险清单

| 风险 | 影响 | 缓解 |
|---|---|---|
| v2rayN 没有稳定外部重载接口 | 无法原子补丁 | Phase 0 验证受监督模式；无可靠入口则版本不支持 |
| 同一核心同时承载 direct 和 proxy | 进程级 WFP 无法区分 | Direct Relay 拆分进程身份 |
| UDP Relay 行为差异 | 某些应用直连失败 | 独立 UDP 测试矩阵和 MTU 测试 |
| DoH 引导解析走错接口 | DNS 泄漏 | 手机绑定 bootstrap；无安全引导即失败 |
| 服务崩溃后 DNS 暂时指向失效 Broker | 短时断网 | SCM 立即恢复、事务日志、测量恢复时限 |
| 接口名称本地化或变化 | 绑定错误 | GUID/LUID 为主，名称只作为核心适配参数并验证 |
| 手机 RNDIS 被误判为校园或反之 | 敏感泄漏 | 校园正证据优先、Unknown 失败关闭、用户记忆 |
| v2rayN 更新改变 schema | 补丁错误 | 精确 allowlist、schema 指纹、拒绝猜测 |
| 第三方同时改 DNS | 回滚覆盖用户修改 | Baseline/Applied/Current 三方恢复 |
| 未知应用内嵌 DoH | 可能经 direct 校园 | 明确边界、已知端点表、允许用户补充 |
| 正式签名或时间戳缺失 | 无法证明更新资产身份 | 候选构建强制签名全部产品二进制、安装器与卸载器；WinVerifyTrust、SPKI pin 和时间戳任一失败都阻止候选或更新 |

## 30. 架构决策记录

### ADR-001：使用 Windows 服务

结论：采用。网络策略需要管理员权限、崩溃恢复和用户会话之外的持续协调。

### ADR-002：不安装自定义内核驱动

结论：采用。首版只使用 Windows 自带 WFP、路由和 DNS API，降低分发与签名门槛。

### ADR-003：增加 Direct Relay

结论：采用。这是同时满足“核心不能经校园泄漏”和“v2rayN direct 可以走校园”的关键隔离层。

### ADR-004：WFP 使用动态会话

结论：采用。服务死亡时过滤对象自动清理，符合异常后恢复网络的产品选择。

### ADR-005：只支持版本 allowlist

结论：采用。安全工具不能根据相似 JSON 猜测兼容。

### ADR-006：外部 DNS 使用本地 Broker

结论：采用。统一实现校园内部 DNS、手机 DoH、失败关闭和日志边界。

### ADR-007：不强制更新

结论：采用。更新只提示，用户决定是否下载与安装。

### ADR-008：无校园时不保护

结论：采用。服务只观察并恢复基线，不改变普通家庭或手机单出口场景。

## 31. 官方技术依据

- v2rayN 发布说明：https://github.com/2dust/v2rayN/releases/
- v2rayN Windows 文件说明：https://github.com/2dust/v2rayN/wiki/Release-files-introduction
- v2rayN sing-box 出站接口绑定实现：https://github.com/2dust/v2rayN/blob/6f50206606e76040b0251ce8dbe2890fcb81cb7a/v2rayN/ServiceLib/Services/CoreConfig/Singbox/SingboxConfigTemplateService.cs
- v2rayN Xray 出站接口绑定实现：https://github.com/2dust/v2rayN/blob/6f50206606e76040b0251ce8dbe2890fcb81cb7a/v2rayN/ServiceLib/Services/CoreConfig/V2ray/V2rayConfigTemplateService.cs
- v2rayN Xray TUN 默认出站接口实现：https://github.com/2dust/v2rayN/blob/6f50206606e76040b0251ce8dbe2890fcb81cb7a/v2rayN/ServiceLib/Services/CoreConfig/V2ray/V2rayInboundService.cs
- Xray Socket 选项：https://xtls.github.io/en/config/transports/sockopt.html
- Xray TUN 入站：https://xtls.github.io/en/config/inbounds/tun.html
- sing-box Dial Fields：https://sing-box.sagernet.org/configuration/shared/dial/
- sing-box Route：https://sing-box.sagernet.org/configuration/route/
- sing-box TUN：https://sing-box.sagernet.org/configuration/inbound/tun/
- WFP 对象和动态会话：https://learn.microsoft.com/en-us/windows/win32/fwp/object-management
- WFP ALE connect 字段：https://learn.microsoft.com/en-us/windows/win32/api/fwpsu/ne-fwpsu-fwps_fields_ale_auth_connect_v4
- WFP 各层可用过滤条件：https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer
- GetBestRoute2：https://learn.microsoft.com/en-us/windows-hardware/drivers/network/getbestroute2
- NotifyRouteChange2：https://learn.microsoft.com/en-us/windows-hardware/drivers/network/notifyroutechange2
- SetInterfaceDnsSettings：https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-setinterfacednssettings
- .NET 发布与支持策略：https://learn.microsoft.com/en-us/dotnet/core/releases-and-support
- WPF for .NET 10：https://learn.microsoft.com/en-us/dotnet/desktop/wpf/whats-new/net100

## 32. 发布前必须回答的问题

以下问题不是留给用户补需求，而是工程团队在 Phase 0 必须用代码和抓包回答：

1. 对每个支持的 v2rayN 版本，如何在核心读取配置之前完成受监督补丁和启动？
2. Xray 与 sing-box 的 TCP、UDP、域名和 IPv6 direct 是否都能可靠经过 Direct Relay？
3. WFP 在目标 Windows 11 构建上能否按应用和校园接口精确阻断所有核心连接？
4. 手机 WiFi、USB RNDIS 和有线热点在重新连接后，GUID、LUID、IfIndex 如何变化？
5. DNS Broker 崩溃后，SCM 恢复到原 DNS 的最长实测时间是多少？
6. v2rayN 切换节点或更新订阅时，校园接口抓包是否始终为零敏感包？
7. 服务在保护事务每一步被终止后，重启能否恢复到完全一致的基线？

这些问题全部有自动化测试和真实抓包证据后，架构才从“设计完成”进入“可发布实现”。
