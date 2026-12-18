# SOP-03：业务接口 HTTP 5xx 与高延迟排障手册

- **适用告警**：`ServiceSlowResponse`, `ServiceProbeFailed`
- **故障类别**：`http_5xx`
- **关键词**：5xx, 500, 502, 503, 504, 延迟, 超时, 响应慢, 连接池, ServiceSlowResponse, latency

## 1. 现象特征
1. Blackbox 外部探测延迟 `probe_duration_seconds` 持续超过 `2s`，或外部探活返回非 2xx 错误状态码（500/502/503/504）。
2. 用户侧反馈页面白屏、接口报错或请求长时间转圈超时。

## 2. 标准排查步骤（L0 只读取证）
1. **核实外部探测指标**：查询 `probe_success`、`probe_http_status_code` 与 `probe_duration_seconds`，确认是完全不可达还是慢响应/5xx。
2. **拉取脱敏错误日志**：调用 `get_container_logs` 检索 `ERROR`、`Timeout`、`ConnectionPool`、`deadlock`、`500` 等核心堆栈线索。
3. **检查容器资源与状态**：调用 `get_container_status` 排除容器 OOM 重启或资源耗尽引发的连锁超时。

## 3. 分级处置策略
- **无状态应用容器连接池/线程池假死导致持续 5xx**：推荐 `restart_container` 优雅重启重置连接池止损（受 `MANAGED_CONTAINERS` 白名单保护）。
- **明确为上游数据库慢查询、第三方依赖故障或新发布代码缺陷**：推荐 `manual_escalation`，优先回滚发布版本或转 DBA/研发定位根治。

## 4. 人工复核与根治建议
1. 在宿主机使用 `curl -o /dev/null -s -w "TCP:%{time_connect}s TTFB:%{time_starttransfer}s Code:%{http_code}\n" <URL>` 判断慢在网络还是后端处理。
2. 为所有下游 DB/Redis/HTTP 调用配置严格超时与熔断降级，排查并优化慢 SQL 索引。
