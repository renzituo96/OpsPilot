# SOP-01：容器与宿主机 CPU 持续高负载排障手册

- **适用告警**：`ContainerHighCPU`, `HostHighCPUUsage`
- **故障类别**：`cpu`
- **关键词**：CPU, 飙升, 高负载, 负载过高, 满载, ContainerHighCPU, HostHighCPUUsage, 热点线程

## 1. 现象特征
1. cAdvisor 容器 CPU 核使用率持续超过 `0.85` 核，或宿主机 CPU 使用率超过 `85%`。
2. 伴随接口延迟升高、请求排队或健康检查响应变慢。

## 2. 标准排查步骤（L0 只读取证）
1. **核实监控指标**：查询 `rate(container_cpu_usage_seconds_total{name!=""}[1m])` 及宿主机 `100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[1m])) * 100)`，确认是单个业务容器还是宿主机整体飙高。
2. **检查容器运行态**：调用 `get_container_status` 核实目标容器状态、重启次数及内存限额。
3. **拉取运行日志**：调用 `get_container_logs` 检查是否存在死循环、异常重试风暴、高频 GC 或大批量报表/导出任务。

## 3. 分级处置策略
- **无状态业务容器异常死循环/卡死**：推荐 `restart_container`（目标为对应业务容器，严格受 `MANAGED_CONTAINERS` 白名单、300s 冷却与每小时 3 次熔断保护）。
- **宿主机层面高负载（`HostHighCPUUsage`）或有状态中间件**：推荐 `manual_escalation`，严禁 AI 自动操作宿主机或数据库。

## 4. 人工复核与根治建议
1. 登录宿主机使用 `top -H -p <PID>` 定位高耗 CPU 线程，结合语言堆栈工具（如 `jstack` / `py-spy`）分析热点代码。
2. 对高频重计算接口补充限流、异步队列削峰，并为容器合理设置 CPU 限额防止影响同机其他服务。
