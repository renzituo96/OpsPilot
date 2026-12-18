# SOP-02：容器内存高位与 OOMKilled 排障手册

- **适用告警**：`ContainerHighMemory`, `ContainerOOMKilled`, `HostHighMemoryUsage`
- **故障类别**：`memory`
- **关键词**：内存, OOM, OOMKilled, ExitCode 137, 内存泄漏, ContainerHighMemory, ContainerOOMKilled, HostHighMemoryUsage

## 1. 现象特征
1. 容器内存占比（`container_memory_working_set_bytes / container_spec_memory_limit_bytes`）持续超过 `85%`，或已触发 Linux OOM Killer（退出码 `137`）。
2. 宿主机可用内存不足（`HostHighMemoryUsage` > `85%`），Swap 使用量持续上升。

## 2. 标准排查步骤（L0 只读取证）
1. **核实容器状态**：调用 `get_container_status` 检查 `oom_killed` 标记、`exit_code`（`137` 为内核强杀铁证）、`restart_count` 与 `memory_limit_mb`。
2. **核实内存指标**：查询 `container_memory_working_set_bytes` 及 `increase(container_oom_events_total[5m])`。
3. **排查日志线索**：调用 `get_container_logs` 检索 `OutOfMemory`、缓存堆积、大对象加载或批量导入异常日志。

## 3. 分级处置策略
- **无状态业务容器内存逼近上限或已 OOMKilled**：推荐 `restart_container` 优雅重启释放泄漏内存快速止损（受 `MANAGED_CONTAINERS` 白名单保护）。
- **宿主机整体内存不足（`HostHighMemoryUsage`）或数据库/Redis 等有状态容器**：推荐 `manual_escalation`，转交值班 SRE / DBA 人工评估扩容或调优。

## 4. 人工复核与根治建议
1. 登录宿主机执行 `dmesg -T | grep -iE "oom|killed"` 确认内核强杀时间与进程。
2. 协同研发排查本地缓存未设容量上限/TTL 导致的内存泄漏；若为正常业务增长导致，适当调大容器 `mem_limit`。
