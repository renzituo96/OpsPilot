# SOP-05：核心业务容器宕机与服务不可达排查手册

- **适用告警**：`DemoServiceDown`
- **故障类别**：`availability`
- **关键词**：宕机, 服务不可达, ServiceDown, up == 0, 容器退出, exited, unavailable

## 1. 现象特征
1. Prometheus 探活指标 `up{job="demo-service"} == 0` 持续 10 秒以上。
2. 业务端口无法访问，所有入口流量全部失败（P0/Critical 级严重故障）。

## 2. 标准排查步骤（只读取证）
1. **核查容器状态**：立即调用 `get_container_status` 检查 `opspilot-demo-service` 的真实状态（`exited` / `dead` / `restarting`）、退出码（`ExitCode`）及是否被 `OOMKilled`。
2. **拉取退出前日志**：调用 `get_container_logs` 获取容器停止前的最后 50 行日志，确认是人工停机、致命未捕获异常还是启动配置错误。
3. **核查 Prometheus 探活历史**：确认是否为网络抖动还是进程彻底终止。

## 3. 常见根因
- 误操作执行停机或宿主资源紧张导致容器异常退出。
- 进程遇到未捕获异常崩溃，或因 OOM（ExitCode 137）被系统强杀。
- 配置错误导致容器启动即退出（CrashLoop）。

## 4. 分级处置策略
- **L2 审批自愈（高优先级止损）**：对托管白名单内的无状态业务容器，建议经值班 SRE 人工审批后执行白名单动作 `restart_container`（内部受 5 分钟冷却期与每小时最多 3 次熔断保护），拉起服务恢复流量。
- **事后复盘**：服务恢复后需结合退出前日志进一步确认根因，防止二次宕机。

## 5. 恢复验收标准
- 容器状态恢复为 `running`，`/health` 接口返回 HTTP 200，Prometheus 探活 `up{job="demo-service"} == 1`。
