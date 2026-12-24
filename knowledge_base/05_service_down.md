# SOP-05：业务服务宕机、容器崩溃与健康检查失败排查手册

- **适用告警**：`ContainerCrashed`, `ContainerCrashLoop`, `ContainerStoppedUnexpectedly`, `ContainerUnhealthy`, `ContainerRestartingFrequently`, `ServiceProbeFailed`
- **故障类别**：`availability`
- **关键词**：宕机, 退出, crashed, exited, CrashLoop, unhealthy, 容器停止, die 事件, 服务不可用

## 1. 现象特征
1. Docker Events 秒级捕获 `die`（非 0 退出码）或 `health_status: unhealthy` 事件，或 15s 周期巡检兜底发现。
2. 容器退出码非 0（`ContainerCrashed`）、反复重启（`ContainerCrashLoop` / 5 分钟内 `RestartCount` 增量 ≥ 2）、原生 Healthcheck 持续 unhealthy。
3. 容器正常退出 `ExitCode=0`（可能为人工 `docker stop`）单独标记为 `clean_stop` 类告警。

## 2. 标准排查步骤
1. `get_container_status` 查看 `status`、`exit_code`、`oom_killed`、`restart_count` 与 `tier`。
2. 拉取脱敏日志与重启后新日志，检索 `SyntaxError` / `ModuleNotFoundError` / `Address already in use` / 配置缺失等硬错误。
3. 核对 `down_stateful_services` 排查上游数据库/中间件是否同时宕机。

## 3. 二分处置策略
- **可控自愈（轨道 A）**：无状态业务容器（`tier=stateless`）异常退出（ExitCode != 0）、OOM、CrashLoop 未超熔断上限、Healthcheck unhealthy，且排除硬报错与上游依赖宕机 -> 自动 `start` / `restart` -> 业务级真实复检（运行态 + 无二次崩溃 + 端口/HTTP 连通 + 新日志无硬错） -> 结单发 🟢 报告。若自愈执行失败或复检失败，立即升级 🔴 高危告警。
- **高危告警（轨道 B）**：
  - `ExitCode=0` 正常退出：为避免误拉起人工执行 `docker stop` 已停止的服务，系统**不自动拉起**，推送告警供人工确认。
  - 有状态数据库/中间件、`tier=critical` 核心服务、代码语法/导包错、端口冲突、配置缺失、上游依赖宕机：零自动变更，立即推送 🔴《高危故障告警通知》（含归属团队、证据链与排查命令）。人工修复后系统自动感知恢复健康并推送 ✅《故障恢复闭环》。
- **发布防误报**：计划内发版重启前请通过 `POST /api/v1/silences` 创建维护静默窗口，发版完成后取消静默。
