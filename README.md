# OpsPilot — 企业级 AIOps 零盲区监测与全自动自愈平台

> 定位：**零盲区监测感知 → AI 根因诊断 → 安全护栏内全自动自愈 → 高危故障精准单向告警 → 人工修复自动核销闭环**。
> 彻底摒弃群聊双向对话与按钮审批，通知全出站单向触达；可视化统一由 **Grafana 双大盘** 承载。

[![Python](https://img.shields.io/badge/Python-3.11-blue.svg)](backend/requirements.txt)
[![Stack](https://img.shields.io/badge/Stack-Prometheus%20%7C%20Alertmanager%20%7C%20Grafana-orange.svg)](#)
[![Notify](https://img.shields.io/badge/Notify-Feishu%20Webhook%20%7C%20DingTalk%20%7C%20WeCom-00B96B.svg)](#)

---

## 一、核心能力

| 维度 | 企业级能力 |
| :--- | :--- |
| **零盲区监测感知** | Docker `events` 原生事件流秒级捕获 `oom` / `die` / `health_status: unhealthy`（15s 巡检兜底）+ 多策略多端口探活（显式 `probe_url` → 原生 `HEALTHCHECK` → 容器 IP 直连/映射端口，连续 2 次防抖）+ 时间游标增量日志扫描（字节预算防丢错、服务级排除正则） |
| **跨网与 127.0.0.1 探活打通** | 自动将 OpsPilot 后端与 Blackbox 接入业务容器所在的 bridge 网络（绝不改动业务容器网络配置），彻底解决业务未加入 `opspilot-net` 或仅绑定 `127.0.0.1:端口` 时的探活盲区 |
| **Prometheus FileSD 自动接入** | 业务容器启动后自动生成 `targets_http.json` / `targets_tcp.json`，无需手改 `prometheus.yml`、无需 `reload`，Blackbox / cAdvisor / Grafana 自动纳管；`GET /api/v1/services` 一键体检接入质量 |
| **AI 根因诊断** | 并发 L0 只读取证（状态/指标/脱敏日志/主动探活/同机上下游依赖快照/宿主机 TopN 容器/磁盘水位/BM25 SOP），LLM `response_format` JSON 强约束 + 指数退避重试 + Token 统计，仅使用大模型诊断，未配置或失败自动重试后转 🔴 人工告警（绝不盲目自动变更） |
| **二分自愈决策** | **🟢 可控故障**（无状态非上游/非硬错/置信度达标/冷却熔断内）自动拉起或优雅重启并做业务级真实复检；**🔴 高危/不可自愈**（有状态、核心标红、tier=critical、宿主机 CPU/内存、上游宕机、代码配置硬错、低置信度）零自动变更直接告警 |
| **自愈失败秒级升级** | AI 执行失败、复检假恢复/启动即崩或触发每小时熔断上限时，立即升级推送 🔴《高危故障告警通知》（绝不卡在中间态静默挂死） |
| **宿主机磁盘策略 B** | 磁盘水位告警时先自动安全清理 Docker 悬空镜像与构建缓存（绝不删容器、数据卷、有标签镜像与业务文件）并复检水位；回落至阈值下自动结单，仍超阈值立即升级 🔴 人工告警 |
| **单向精准通知** | 统一一个飞书群 Webhook（`FEISHU_WEBHOOK`，支持 HMAC-SHA256 加签），标准 SRE 卡片模板 + 二次脱敏：P1 紧急 🔴 红卡 @ 值班人、P2 重要 🟠 橙卡不 @all、P3 关注 🟡 黄卡、🟢 自愈与 ✅ 恢复绿卡不 @；保留极简钉钉/企业微信/通用 Webhook 出站兼容 |
| **防误伤与防误拉起** | 显式 `tier` 标签 + 镜像优先有状态识别（`redis-gateway` 代理不误判为 Redis 数据库）；识别 `ExitCode=0` 正常停止不自动拉起；发布维护静默窗口（Silence API）；有界线程池 + 事件级互斥锁 + SQLite WAL |

---

## 二、端到端闭环流程

```mermaid
flowchart TD
    S1["1. 业务容器启动（业务零改动，可选 config/services.yaml 精细配置）<br/>自动同步 FileSD + 动态接入业务 bridge 网络"]
    S2["2. 双引擎监测：Docker Events 秒级流 + 多策略探活 + 增量日志 + Blackbox/Node"]
    S3["3. 维护静默检查 + 统一指纹/同容器窗口收敛 -> Incident"]
    S4["4. AI 大模型并发只读取证与根因诊断（JSON 强约束 + 退避重试）"]
    S5{"5. 二分决策：满足全部自动自愈条件？"}

    A1["🟢 轨道 A：护栏检查（开关/静默/冷却/每小时熔断）-> 拉起或优雅重启"]
    A2{"业务级真实复检：运行态 + 未二次崩溃 + 探活通过 + 新日志无硬错"}
    A3["自动结单计算 MTTR -> 飞书通知群推送《AI 自愈闭环报告》（不 @ 人）"]

    B1["🔴 轨道 B：零自动变更 / 自愈失败 / 熔断 -> 立即升级高危告警"]
    B2["同一飞书群推送《高危故障告警》：根因 + 证据链 + owner + SOP 命令 + 自动 @值班人"]
    B3["运维人员人工介入修复"]
    B4["后台巡检自动感知恢复健康 -> 核销事件计算 MTTR -> 同一飞书群推送《恢复闭环通知》（不 @ 人）"]

    S1 --> S2 --> S3 --> S4 --> S5
    S5 -->|是| A1 --> A2
    A2 -->|通过| A3
    A2 -->|失败| B1
    S5 -->|否| B1
    B1 --> B2 --> B3 --> B4
```

---

## 三、3 分钟快速部署

```bash
git clone https://github.com/renzituo96/OpsPilot.git /opt/opspilot
cd /opt/opspilot
cp .env.example .env && chmod 600 .env
```

编辑 `.env`（`LLM_API_KEY` 必填，系统仅使用大模型诊断；飞书 Webhook 按需填写）：
```ini
LLM_BASE_URL=https://api.deepseek.com/v1
LLM_MODEL=deepseek-chat
LLM_API_KEY=sk-你的Key

# 飞书群 -> 群机器人 -> 添加「自定义机器人」-> 开启「签名校验」复制 SEC 密钥与 Webhook 地址（只需一个群）
FEISHU_WEBHOOK=https://open.feishu.cn/open-apis/bot/v2/hook/xxxx
FEISHU_WEBHOOK_SECRET=SECxxxxxxxx

API_ADMIN_TOKEN=请设置一个随机长字符串
GRAFANA_ADMIN_PASSWORD=请修改Grafana强密码
```

一键启动全部 7 个容器：
```bash
docker compose up -d --build
docker compose ps
curl -s http://127.0.0.1:8000/health
curl -s http://127.0.0.1:8000/api/v1/services   # 纳管体检：探活状态、tier 分级、FileSD 同步核验
```

访问地址：
- **Grafana 双大盘（唯一可视化入口）**：`http://<服务器IP>:3000`（默认首页即 AIOps 自愈总览大盘）
- **Prometheus**：`http://127.0.0.1:9090`（仅本机回环绑定）
- **OpsPilot REST API**：默认仅宿主机 `http://127.0.0.1:8000`（可通过 `BACKEND_BIND_IP` 调整；管理写接口及 Alertmanager 入站 `/api/v1/alerts/webhook` 均启用 `API_ADMIN_TOKEN` 鉴权，支持 `X-OpsPilot-Token` 请求头或 `Authorization: Bearer`；手动重诊断接口支持 `?dry_run=true` 仅刷新诊断报告而不执行任何处置或推送）

> 详细接入与运维手册见 [部署与使用指南](docs/部署与使用指南.md) 与 [企业级优化实施方案](docs/企业级优化实施方案.md)。

---

## 四、业务接入规范（统一只改 `config/services.yaml`，业务零改动）

宿主机非 OpsPilot 容器默认全部自动发现纳管。若需按业务指定分级、探活接口或负责人，**唯一需要编辑的文件是 `config/services.yaml`**——不修改业务代码、不修改业务 `docker-compose.yml`、不依赖任何 Docker Labels（业务标签一律不参与配置）。

保存 `services.yaml` 后几秒内自动热加载生效，无需重启 OpsPilot 或业务容器。

| `services.yaml` 字段 | 可选值 / 示例 | 作用 |
| :--- | :--- | :--- |
| `name` | `order-api` | 服务名（必填）：匹配容器名，或 Docker Compose 服务名 |
| `container` | `order-api-1` | 可选：显式绑定具体容器名（当 `name` 为独立业务别名时使用） |
| `tier` | `stateless` / `stateful` / `critical` | `stateless` 允许护栏内自动重启；`stateful` 与 `critical` 强制仅高危告警 |
| `probe_url` | `"http://my-api:8080/health"` | 指定权威业务健康接口（优先于端口探测） |
| `probe_port` | `8080` | 未写 `probe_url` 时指定容器内部探测端口（无状态业务 HTTP 优先 + 非协议异常 TCP 兜底，有状态默认 TCP） |
| `owner` | `订单组` | 高危告警通知与 Prometheus 标签中标明归属团队 / 负责人 |
| `managed` | `false` | 设为 `false` 彻底忽略该容器（不探活、不写 FileSD、不告警） |
| `log_exclude` | `"healthcheck\|heartbeat"` | 忽略特定无害日志正则，避免日志风暴误报 |

也支持在本机没有对应容器时，仅声明 `name` + 完整 `probe_url` 接入外部 HTTP 服务（自动探活与告警，不执行远端容器操作）。

## 五、项目结构

```text
OpsPilot/
├── docker-compose.yml               # 7 容器编排（后端 + Grafana 双大盘 + Prometheus/Alertmanager + 3 Exporter）
├── config/services.yaml             # 唯一业务配置文件（分级/探活/负责人/忽略，保存热加载）
├── backend/
│   ├── Dockerfile / requirements.txt
│   ├── app/
│   │   ├── main.py                  # FastAPI 入口、有界线程池、后台控制器与启动断点恢复
│   │   ├── config.py / models.py    # 精简配置与数据契约
│   │   ├── core/
│   │   │   ├── docker_watcher.py    # Docker Events 实时流 + 多策略多端口探活 + 时间游标增量日志
│   │   │   ├── discovery.py         # services.yaml 服务配置 + 动态网络接入 + FileSD 同步 + 体检
│   │   │   ├── risk.py              # 二分决策引擎（自动自愈 vs 高危告警）
│   │   │   ├── deduplicator.py      # 静默过滤 + 统一语义指纹 + 窗口收敛
│   │   │   └── metrics.py           # 低基数 Prometheus SRE 指标
│   │   ├── agent/                   # orchestrator.py（纯诊断）/ tools.py（纯 L0 只读）/ rag.py（BM25 SOP）
│   │   ├── remediation/executor.py  # 纯自愈执行（冷却熔断/真实复检/失败升级/磁盘策略B/自动核销）
│   │   ├── notify/notifier.py       # 纯单向通知中心（统一一个飞书群加签 Webhook + 钉钉/企微极简出站）
│   │   ├── api/routes.py            # 精简运维 REST API（services / incidents / silences / policy）
│   │   └── db/database.py           # SQLite WAL + 指纹索引表 + silences + 执行审计
│   └── tests/                       # 端到端离线自动化测试
├── deploy/                          # Prometheus (file_sd + alert_rules)、Blackbox、Alertmanager、Grafana 双大盘
├── knowledge_base/                  # SOP Markdown（自动热重载）
└── scripts/backup_sqlite.sh         # SQLite 在线热备份脚本
```

### 运行本地自动化测试

```bash
python -m venv .venv
# Windows: .venv\Scripts\pip install -r backend/requirements.txt
# Linux:   .venv/bin/pip install -r backend/requirements.txt
cd backend
# Linux: PYTHONPATH=. ../.venv/bin/pytest -q
# Windows: $env:PYTHONPATH="."; ..\.venv\Scripts\pytest -q
```
