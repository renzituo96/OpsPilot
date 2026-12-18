# SOP-05：业务服务探活失败与容器宕机排障手册

- **适用告警**：`ServiceProbeFailed`
- **故障类别**：`availability`
- **关键词**：宕机, 不可达, 探活失败, 容器停止, Exited, CrashLoop, ServiceProbeFailed, down, probe_success

## 1. 现象特征
1. Blackbox 外部探活 `probe_success == 0` 持续 15 秒以上，业务健康接口或 TCP 端口无法连通。
2. 对应业务容器可能已处于 `exited`、`restarting` 状态，或进程卡死无法响应请求。

## 2. 标准排查步骤（L0 只读取证）
1. **检查容器元数据**：调用 `get_container_status` 核实 `status`、`running`、`oom_killed`、`exit_code`（`0` 为优雅退出、`1` 为启动报错、`137` 为 OOM/强杀）及 `restart_count`。
2. **拉取退出前日志**：调用 `get_container_logs` 查看进程退出前的最后 40 行遗言日志，排除配置缺失、端口冲突或致命异常。
3. **核实黑盒探针**：查询 `probe_success` 与 `probe_http_status_code` 确认是否全部节点不可达。

## 3. 分级处置策略
- **无状态业务容器停止或进程假死**：推荐 `restart_container`（目标为具体容器名）；若容器在 `MANAGED_CONTAINERS` 白名单内可自动拉起或通过飞书卡片一键点击确认重启，执行后自动复检容器运行态与 Healthcheck。
- **有状态数据库/中间件或反复启动即崩溃（配置/代码错误）**：推荐 `manual_escalation`，避免无意义重复重启。

## 4. 人工复核与根治建议
1. 重启恢复后确认 `docker ps`、`probe_success == 1` 且业务核心接口返回 HTTP 200。
2. 若为 `ExitCode=1` 导致 CrashLoop，先修复环境变量/挂载权限/代码 bug 再重新发布；建议为关键业务容器配置 `restart: unless-stopped` 与原生 `HEALTHCHECK`。
