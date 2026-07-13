# RoutePilot 归档清单

## 归档信息

| 项目 | 内容 |
|---|---|
| 归档日期 | 2026-07-13 |
| 原分支 | routepilot-implementation |
| 基线提交 | 42f9c82149f7507ff998198442f22854fe576138 |
| 归档原因 | 工作区转入 DuskFlowFence 开发 |
| 文件数量 | 1322 个，包含本清单和原构建缓存 |
| 归档大小 | 约 194 MiB，主要是原测试构建缓存 |

该目录保存归档发生时 RoutePilot 的实际工作树，不是只保存最后一次提交。原有未提交源码和测试改动、发布目录以及源代码压缩包均被保留。

本地目录中的 bin 和 obj 构建缓存也被保留，但它们仍受仓库根 .gitignore 规则约束，不属于长期版本化资产。长期恢复依赖源码、outputs、历史 bundle 和未提交补丁。

## 内容

| 路径 | 说明 |
|---|---|
| RoutePilot.sln | 原解决方案 |
| README.md | 原 RoutePilot 根说明 |
| src | 原源码及本地 bin、obj |
| tests | 原测试及本地 bin、obj |
| docs/superpowers | 原设计规格与实施计划 |
| outputs | 构建说明、发布目录和源代码压缩包 |
| routepilot-history.bundle | 可独立恢复的 Git 历史 |
| routepilot-working-tree.patch | 相对于基线提交的 10 个未提交文件改动 |

DuskFlowFence 的产品需求与技术架构没有放入本归档，它们继续位于活动目录 docs/duskflowfence。

## 未提交改动

归档时共有 10 个已跟踪文件被修改：

- README.md；
- src/RoutePilot.App/MainWindow.xaml；
- src/RoutePilot.App/MainWindow.xaml.cs；
- src/RoutePilot.App/Services/SupervisorService.cs；
- src/RoutePilot.App/Services/TrayIconService.cs；
- src/RoutePilot.Core/Services/RouteReconciler.cs；
- src/RoutePilot.Core/ViewModels/MainViewModel.cs；
- tests/RoutePilot.App.Tests/SupervisorServiceTests.cs；
- tests/RoutePilot.Core.Tests/MainViewModelTests.cs；
- tests/RoutePilot.Core.Tests/RouteReconcilerTests.cs。

补丁统计为 164 行新增、56 行删除。未跟踪的 outputs/RoutePilot-publish 和 outputs/RoutePilot-source.zip 已直接保存在 outputs 中。

## 校验值

| 文件 | SHA-256 |
|---|---|
| routepilot-history.bundle | 3BCF7B2B178A177BBFDAB402E1DA86529715CAF4D7659DE19182C7EA2F062FDA |
| routepilot-working-tree.patch | 75FD4116CF5C7319D11BABB3A5674632880781EE4E338E085844A39F698C8D23 |
| outputs/RoutePilot-source.zip | C31284CDFD29E939B76E28684C7C407B7517D9922B9987EBF2E8FEAF2CCA3654 |

归档创建时已经通过 git bundle verify，bundle 记录了完整历史。

## 恢复方式

若只需要查看归档时的最终代码，直接复制本目录中的 src、tests、docs、README.md 和 RoutePilot.sln 到一个新目录。

若需要恢复 Git 历史：

1. 使用 routepilot-history.bundle 克隆到新的独立目录；
2. 切换到 routepilot-implementation；
3. 应用 routepilot-working-tree.patch；
4. 如需发布产物，再从本目录 outputs 复制。

不要把本归档中的 RoutePilot 设计直接当作 DuskFlowFence 的实现基础；两者的安全模型和技术架构不同。
