# DuskFlowFence Maintenance CLI

`DuskFlowFence.Maintenance.exe` 是管理员维护与故障后离线恢复工具。它不会自动触发 UAC；请从管理员终端运行。

## 用户命令

```text
DuskFlowFence.Maintenance status [--json]
DuskFlowFence.Maintenance restore [--json]
DuskFlowFence.Maintenance verify-clean [--json]
DuskFlowFence.Maintenance verify-idle [--json]
```

- `status`：只读检查服务、恢复 journal、DNS checkpoint、已知临时配置和 DuskFlowFence WFP 对象。
- `restore`：若服务存在，先通过 SCM 正常 Stop 并等待服务自行恢复；仅在仍有遗留状态时进入离线恢复。
- `verify-clean`：只读验证所有受管状态都已清理，不会把“无法检查”报告为 clean。
- `verify-idle`：供 App 正常退出/崩溃验收使用；只在服务仍为 `Running`，且 DNS checkpoint、recovery journal、WFP/helper/core 等其他受管状态均已回到空闲基线时返回 clean。它不会把运行中的服务本身误报为残留。
- 除可选的 `--json` 外，任何多余或未知参数都按 usage error 处理。

用户命令退出码：`0` 表示完成或 clean，`1` 表示冲突/仍有受管残留，`2` 表示参数错误或当前进程不是管理员，`3` 表示检查或恢复失败。

## 离线恢复安全边界

恢复固定读取 `%ProgramData%\DuskFlowFence\state\recovery.json` 和 `dns-checkpoint.json`。DNS checkpoint 必须通过严格 schema、大小、重解析点和仅 System/Administrators 的 ACL 校验。

离线恢复顺序如下：

1. 确认服务已停止，并全量枚举固定 Provider/SubLayer 下的 DuskFlowFence WFP 对象；不能证明为空时停止。
2. 只对 journal 中同时记录 PID、helper 类型、安装目录内映像路径、SHA256 和启动时间且当前身份完全一致的 Broker/Relay/CoreShim 进程执行终止。
3. 核心替换按 baseline/applied/current 三向比较恢复；外部修改保留。
4. CoreShim session 与 managed artifact 只有在当前 SHA256 等于 journal 中的 applied SHA256 时才删除；文件缺失视为已经恢复，哈希不同视为冲突。
5. 使用共享的 `DnsSettingsTransactionCoordinator` 和完整 IPv4/IPv6 checkpoint 恢复 DNS。只有结果为 `Restored` 且事务 ID/revision 再校验一致时删除 DNS checkpoint；`Conflict` 永久保留等待处理。
6. 再次独立枚举 WFP 所有权对象。只有全部步骤成功且第二次检查为 clean，才把 recovery journal 标记为 `Restored` 并删除。

工具不会按进程名批量结束进程，也不会读取或删除 v2rayN 的持久节点、订阅、数据库或常规配置文件。

## 安装器内部兼容命令

Inno Setup 实际使用以下内部命令管理 Windows 服务；它们不是普通用户接口：

```text
DuskFlowFence.Maintenance service-exists [--timeout-seconds 90]
DuskFlowFence.Maintenance service-snapshot --snapshot-file <绝对临时路径>
DuskFlowFence.Maintenance service-stop [--snapshot-file <绝对临时路径>] [--timeout-seconds 90]
DuskFlowFence.Maintenance service-start [--timeout-seconds 90]
DuskFlowFence.Maintenance service-install --service-binary <绝对路径> [--timeout-seconds 90]
DuskFlowFence.Maintenance service-restore-config --snapshot-file <绝对临时路径> [--timeout-seconds 90]
DuskFlowFence.Maintenance service-delete --service-binary <绝对路径> [--timeout-seconds 90]
```

这些命令保留退出码 `0`（成功/存在）、`3`（服务不存在，仅 `service-exists`）、`64`（参数错误）和 `70`（操作失败）。

`service-snapshot` 在停止旧服务前，以 `CreateNew`、受限 ACL、重解析点拒绝和 SHA-256 完整性保护写入一次性 SCM 快照。快照包含 binary path、启动类型、服务账号、依赖项、描述、延迟自动启动、失败动作及原运行状态。

`service-stop` 先验证同名服务确属 DuskFlowFence，再发送正常 SCM Stop 并等待，不会强杀服务；若提供 `--snapshot-file`，停止前后还会回读并验证该快照没有变化。服务停止后仍会运行与公开 `restore` 命令相同的离线恢复和最终 clean 验证。任何冲突、遗留状态或无法验证的状态都会返回失败，安装器不得继续覆盖文件。

`service-install` 只接受 `Program Files\DuskFlowFence\Service\DuskFlowFence.Service.exe` 固定布局。注册 LocalSystem 服务前，它会扫描整棵安装树：任何重解析点、非 System/Administrators/TrustedInstaller 的可写 ACL、不可信 owner，或缺少 System/Administrators 控制权均会阻止安装。

SCM 报告 `Running` 不等于安装成功。服务必须先完成 durable bootstrap recovery，再成功占有受信命名管道的 `FirstPipeInstance`，然后在受保护的 `%ProgramData%\DuskFlowFence\state\service-readiness.json` 中原子发布 instance ID、PID、进程启动时间、版本和 clean recovery 证据。Maintenance 校验文件与父目录 ACL、新鲜度、版本和 PID+启动时间，并要求同一进程身份连续稳定运行至少 3 秒。超时或任一校验失败均返回非零退出码，使安装器进入既有回滚流程。

后续安装失败时，`service-restore-config` 会再次执行停止、网络恢复与 clean 验证，再逐字段恢复 SCM 配置和原运行状态并回读确认。`service-delete` 必须先完成同一停止、恢复、验证闭环，再核对 SCM binary、固定安装布局和 PE 产品标记，只有确认属于当前 DuskFlowFence 安装且保持 `Stopped` 才删除服务注册；同名第三方服务一律拒绝修改。
