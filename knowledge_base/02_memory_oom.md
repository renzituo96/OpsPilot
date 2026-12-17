# SOP-02：容器内存泄漏与 OOMKilled 故障排查手册

- **适用告警**：`DemoServiceHighMemory`, `ContainerOOMKilled`, `HostHighMemoryUsage`
- **故障类别**：`memory`
- **关键词**：内存泄漏, OOM, OOMKilled, 内存溢出, 内存占比过高, OrderSessionCache, memory

## 1. 现象特征
1. 容器内存占比 `demo_app_memory_usage_ratio` 持续超过 70%（接近 256MB 限额）。
2. 严重时容器触发 Linux 内核 OOM Killer（`OOMKilled=true`、`ExitCode=137`），引发服务短时中断和重启。

## 2. 标准排查步骤（只读取证）
1. **核验内存指标**：查询 `demo_app_memory_usage_ratio` 与 `demo_app_memory_usage_bytes`，判断内存是否呈持续单调增长（典型内存泄漏特征）。
2. **检查容器元数据**：调用容器检查工具确认 `OOMKilled` 标记、`RestartCount` 以及 `ExitCode` 是否为 `137`。
3. **检索报错日志**：查看容器最近日志，关注 `Memory leak`、`OrderSessionCache`、大对象缓存未设置 TTL/淘汰策略等关键线索。

## 3. 常见根因
- 应用内本地缓存（如 `OrderSessionCache`）未配置最大容量上限或过期淘汰机制，导致堆/RSS 内存持续膨胀。
- 一次性全量加载大文件或大结果集到内存。
- 容器内存配额（`mem_limit`）配置偏小，未匹配业务峰值需求。

## 4. 分级处置策略
- **L1 / 紧急止损**：对于无状态业务容器，若内存持续高位逼近 OOM，可通过审批执行 `restart_container` 快速释放泄漏内存止损（或在演练场景执行 `reset_demo_chaos`）。
- **L2 根治方案**：转交业务研发限制缓存上限（LRU + TTL）并评估是否需要调大容器内存限额。

## 5. 恢复验收标准
- 容器运行状态为 `running`，`demo_app_memory_usage_ratio` 回落至 50% 以下，无新增 OOM 重启。
