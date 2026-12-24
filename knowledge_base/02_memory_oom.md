# SOP-02：内存溢出 OOMKilled 与内存泄漏排查手册

- **适用告警**：`ContainerOOMKilled`, `ContainerHighMemory`, `HostHighMemoryUsage`
- **故障类别**：`memory`
- **关键词**：OOM, OOMKilled, ExitCode 137, 内存溢出, 内存泄漏, 内存占用超 85%

## 1. 现象特征
1. 容器触发 Linux OOM Killer 被内核强杀（`OOMKilled=true`，退出码 137），Docker Events 秒级捕获 `oom` / `die` 事件。
2. 已配置 `mem_limit` 的容器内存 working set 超过 85% 持续 30 秒。
3. 宿主机整体可用内存不足 15%（`HostHighMemoryUsage`），对未配置限额的容器通过 TopN 内存占用定位元凶。

## 2. 标准排查步骤
1. `get_container_status` 核实 `oom_killed`、`exit_code` 与 `tier` 分级。
2. `get_container_metrics` 查看实时内存用量与限额百分比。
3. 检索脱敏日志中 `OutOfMemoryError`、缓存膨胀或大批量加载关键字。

## 3. 二分处置策略
- **可控自愈（轨道 A）**：`tier=stateless` 的无状态业务容器 OOM 退出或内存逼近限额（>85%），且日志无 `SyntaxError`/配置缺失等硬错、同机无上游数据库宕机时，自动拉起或优雅重启释放内存并复检。若日志同时出现 `No space left on device` 或频繁二次崩溃导致触发每小时 3 次熔断，立即升级为 🔴 高危告警。
- **高危告警（轨道 B）**：有状态数据库/缓存（MySQL、Redis、Mongo 等）、`tier=critical` 核心服务或宿主机整体内存过载：严禁自动重启，立即推送 🔴《高危故障告警通知》，附 TopN 容器与排查命令。
