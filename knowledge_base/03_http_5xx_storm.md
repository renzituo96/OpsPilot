# SOP-03：业务接口 HTTP 5xx 错误风暴与高延迟排查手册

- **适用告警**：`DemoServiceHighErrorRate`, `DemoServiceHighLatency`
- **故障类别**：`http_5xx`
- **关键词**：HTTP 500, 5xx, 错误率飙升, 高延迟, P95, ConnectionPoolExhaustedError, 数据库连接池耗尽

## 1. 现象特征
1. 近 1 分钟 HTTP 5xx 错误率超过 20%，伴随 P95 响应延迟超过 1 秒。
2. 前端或调用方大量收到 `500 Internal Server Error` 或超时报错。

## 2. 标准排查步骤（只读取证）
1. **核验业务指标**：查询 5xx 请求速率与 P95 延迟指标，同时核对 CPU 与内存水位，排除资源打满引发的次生超时。
2. **拉取业务错误日志**：提取 `opspilot-demo-service` 最近 50 行 ERROR 日志，重点定位异常堆栈、TraceID 及上游依赖错误（如 `ConnectionPoolExhaustedError`、慢 SQL、上游超时）。
3. **确认容器存活状态**：核实容器是否健康运行且未发生频繁崩溃重启。

## 3. 常见根因
- 下游数据库连接池耗尽（如 `order-db` 慢查询阻塞连接归还，导致 `active=50/50`）。
- 近期发布引入代码空指针/配置错误。
- 下游依赖接口抖动或熔断未生效。

## 4. 分级处置策略
- **L1 / 演练止损**：若确认故障为可恢复的瞬时连接池卡死或演练注入，可通过人工审批执行 `restart_container` 重建连接池止损（演练环境可辅助执行 `reset_demo_chaos`）。
- **L2 生产根治**：必须由 DBA 与业务研发介入排查慢 SQL、补充索引、调整连接池超时参数或执行版本回滚。

## 5. 恢复验收标准
- 连续探活 `/health` 和 `/api/orders` 均返回 HTTP 200，5xx 错误率回落至 1% 以下。
