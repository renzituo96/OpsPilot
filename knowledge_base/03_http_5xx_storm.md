# SOP-03：接口 HTTP 5xx 风暴与端口假死排查手册

- **适用告警**：`ContainerHttp5xx`, `ServiceProbeFailed`, `ServiceSlowResponse`, `ContainerPortUnreachable`, `ContainerLogErrorStorm`
- **故障类别**：`http_5xx`
- **关键词**：5xx, 502, 503, 504, 接口超时, 端口假死, 探活失败, ConnectionPool, 连接池耗尽

## 1. 现象特征
1. 业务探活连续 2 次返回 HTTP 5xx（500/502/503/504）或连接失败超时（容器状态仍为 running）。
2. Blackbox HTTP/TCP 探针 `probe_success == 0`（FileSD 自动同步端点）。
3. 60 秒事件时间窗口内新增 ≥ 5 条高置信度 ERROR/FATAL/5xx 日志（`ContainerLogErrorStorm`）。

## 2. 标准排查步骤
1. 先核对 `host_correlation.down_stateful_services` 与日志中 `Connection refused / Can't connect / timeout` 特征，确认是否为上游 MySQL/Redis 宕机连累。
2. 检查原始日志是否出现 `SyntaxError`、`ImportError`、`Address already in use`、配置缺失或鉴权失败等重启无效硬错误。
3. 查看 `probe_service` 主动探活返回码与延迟，以及 `get_container_metrics` 线程/进程与内存压力。

## 3. 二分处置策略
- **可控自愈（轨道 A）**：无状态业务容器持续 HTTP 5xx 或端口假死（连续探活失败），已排除上游依赖宕机与代码/配置硬错，置信度 ≥ 0.75 且未触发冷却/每小时熔断 -> **AI 直接优雅重启自愈** -> 复检容器运行态、端口真实连通与新日志无硬错 -> 自动结单推送 🟢《AI 自愈闭环报告》。若复检不通过（假恢复/启动即崩），立即无缝升级为 🔴 高危告警。
- **高危告警（轨道 B）**：上游 DB/Redis 宕机、代码配置硬错、纯错误日志风暴（探活尚正常）、轻微响应延迟（`ServiceSlowResponse`）或有状态服务异常 -> 严禁盲目重启，立即推送 🔴《高危故障告警通知》转人工排查。
