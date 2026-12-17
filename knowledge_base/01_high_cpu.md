# SOP-01：业务容器与宿主机 CPU 使用率飙升排查手册

- **适用告警**：`DemoServiceHighCPU`, `HostHighCPUUsage`
- **故障类别**：`cpu`
- **关键词**：CPU飙升, 高负载, 死循环, 线程打满, report_aggregator, high cpu

## 1. 现象特征
1. Prometheus 指标 `demo_app_cpu_percent` 持续超过 75% 或宿主机 CPU 利用率持续超过 85%。
2. 可能伴随接口 P95 响应延迟升高、请求排队或上游超时。

## 2. 标准排查步骤（只读取证）
1. **核验指标趋势**：查询 `demo_app_cpu_percent` 以及 `rate(demo_http_requests_total[1m])`，区分是“突发流量高峰”还是“单实例计算逻辑死循环/慢任务”。
2. **核验容器状态**：检查 `opspilot-demo-service` 是否处于 `running` 状态，是否存在频繁重启或 CPU 限流。
3. **拉取业务日志**：查看容器最近 50 行日志，定位是否存在批量导出、全表聚合（如 `report_aggregator`）、正则回溯或异常重试循环告警。

## 3. 常见根因
- 后台异步计算/报表汇总任务未做限流或缺少索引，占满容器 CPU 限额。
- 突发业务流量洪峰超出单实例 0.5C 容量。
- 代码死循环或 GC 频繁触发。

## 4. 分级处置策略
- **L1（低风险可逆）**：若确认为演示/演练注入或无状态实例短暂异常线程卡死，可执行白名单动作 `reset_demo_chaos`（清理演练状态）或 `restart_container`（无状态容器优雅重启，需遵守冷却熔断限制）。
- **L2（高风险变更）**：若为真实代码缺陷或流量洪峰，需转研发修复或由 SRE 人工审批执行扩容/限流策略。

## 5. 恢复验收标准
- `demo_app_cpu_percent` 回落至 50% 以下，且 `/health` 接口返回 HTTP 200。
