# OpsPilot：云原生智能告警降噪与 AI 排障平台

[![Python 3.11+](https://img.shields.io/badge/Python-3.11+-3776AB.svg)](#)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688.svg)](#)
[![Docker Compose](https://img.shields.io/badge/Deploy-Docker%20Compose-2496ED.svg)](#)
[![Grafana 11](https://img.shields.io/badge/Dashboard-Grafana%2011-F46800.svg)](#)
[![Prometheus](https://img.shields.io/badge/Metrics-Prometheus%20%2B%20Alertmanager-E6522C.svg)](#)

轻量级云原生 SRE + AIOps 开源平台（**2 核 2G 云服务器常驻约 450MB 内存，无需 GPU**）：基于 `Prometheus + Alertmanager + Grafana + Blackbox Exporter`，结合 **AI 只读取证 Agent + 自动监听 SOP 知识库 + 飞书长连接双轨 ChatOps**，打通监控、降噪、定位、安全自愈与复盘闭环。

```mermaid
flowchart LR
    Biz["业务容器 / 自定义应用<br/>(零代码 · Blackbox + cAdvisor)"] --> Prom["Prometheus + Blackbox + Node/cAdvisor"]
    Prom --> AM["Alertmanager"] -->|Webhook| Dedup["三层告警收敛降噪<br/>(20->1 · 降噪 95%)"]
    Dedup --> Agent["AI 只读取证 Agent<br/>(OpenAI Tool Calling / Mock)"]
    SOP["knowledge_base/*.md<br/>(BM25 · 5s 自动热重载)"] -.-> Agent
    Prom & Biz -.->|5 类只读 L0 工具| Agent
    Agent --> Policy["白名单自愈 & 后台自动核销器<br/>(冷却 300s / 熔断 3次/h)"]
    Policy --> Graf["Grafana 11 双大盘 (:3000)"]
    Policy <--> Chat["飞书长连接 / 钉钉 / 企微<br/>自然语言问答 · 卡片按钮一键审批"]
```

### 核心特性
- **开箱即用**：一键拉起 8 容器，Grafana 自动装配 2 张企业大盘，预装 `Blackbox Exporter` 零代码探测业务。
- **防幻觉只读取证**：告警经指纹去重 + 120s 窗口聚合后，AI 通过 5 类只读 L0 工具核验真实指标/容器/脱敏日志/SOP 后输出根因；兼容任意 OpenAI 协议模型，无 Key 自动降级零成本 `mock` 真取证模式。
- **双轨安全 ChatOps**：飞书企业自建应用 **WebSocket 长连接**（无需公网域名/回调端口），平时自然语言随便问（只读查真数据）；涉及修复、开关自愈、清理历史等变更自动弹出带二次确认的**飞书交互卡片按钮**，点击即安全执行并原地刷新结果。
- **白名单自愈 + 原生核销**：默认对低风险清理与 `MANAGED_CONTAINERS` 托管容器开启白名单自愈（宿主机/数据库永不自动变更）；亲手连服务器敲原生命令后，后台巡检器 5~10 秒内自动复检闭环并统计 MTTR。
- **零自造 CLI · 自动数据治理**：`knowledge_base/*.md` 修改后 5 秒自动热重载；`DATA_RETENTION_DAYS=30` 自动淘汰超期已闭环数据并 `VACUUM` 回收空间。

---

## 一、3 步快速部署（推荐 Linux 2C2G+，已装 Docker）

> **国内云服务器建议**：在 `/etc/docker/daemon.json` 配置镜像加速（如 `https://docker.m.daocloud.io`）与日志上限（`max-size: 20m, max-file: 3`）；若 2G 机器 `free -h` 显示无 Swap，建议先加 2G Swap：`fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile`。

### 1. 克隆项目并配置 `.env`
```bash
git clone https://github.com/renzituo96/OpsPilot.git /opt/opspilot
cd /opt/opspilot && cp .env.example .env && chmod 600 .env
```
按需编辑 `.env`（**不填任何 Key 也可直接用内置 `mock` 模式体验全流程**）：
```ini
# 1) 接入大模型（DeepSeek / 通义千问 / 智谱等任意 OpenAI 兼容接口）
LLM_MODE=llm
LLM_BASE_URL=https://api.deepseek.com/v1
LLM_MODEL=deepseek-chat
LLM_API_KEY=sk-你的密钥

# 2) 接入飞书长连接机器人（推荐，无需公网域名/端口；钉钉/企微 Webhook 见 .env.example）
FEISHU_APP_ID=cli_你的AppID
FEISHU_APP_SECRET=你的AppSecret

# 3) 国内机器可选镜像加速
GRAFANA_IMAGE=docker.m.daocloud.io/grafana/grafana:11.4.0
CADVISOR_IMAGE=gcr.m.daocloud.io/cadvisor/cadvisor:v0.49.1
BLACKBOX_EXPORTER_IMAGE=docker.m.daocloud.io/prom/blackbox-exporter:v0.25.0
```

### 2. 一键启动全部 8 个容器
```bash
docker compose up -d --build
docker compose ps
curl -s http://127.0.0.1:8000/health
```

| 服务 | 访问地址 | 默认凭据 / 说明 |
| :--- | :--- | :--- |
| **Grafana 监控与 AIOps 大盘** | `http://<服务器IP>:3000` | `admin` / `opspilot123`（可在 `.env` 修改） |
| **OpsPilot API & Swagger** | `http://<服务器IP>:8000/docs` | 全套 REST 接口与调试界面 |
| **Prometheus / Alertmanager** | `:9090` / `:9093` | 采集目标、告警规则与推送状态 |

### 3. （可选）2 分钟绑定飞书双向长连接
1. 打开 [飞书开放平台](https://open.feishu.cn/app) 创建企业自建应用 → 开启 **「机器人」** 能力 → 开通权限：`im:message`、`im:message:send_as_bot`、`im:message.group_at_msg:readonly`（私聊加 `im:message.p2p_msg:readonly`）。
2. 将 `App ID` / `App Secret` 填入 `.env` 并启动后端，然后回到飞书 **「事件与回调」**：
   - **事件配置**：选 **使用长连接接收事件** 保存 → 添加 `接收消息 v2.0 (im.message.receive_v1)`。
   - **回调配置**：选 **使用长连接接收回调** 保存 → 添加 `卡片回传交互 (card.action.trigger)`。
3. 发布版本并把机器人拉进值班群，群里发一句 **`@机器人 在吗`** 即自动永久绑定该群为默认推送目标。

---

## 二、3 步零代码接入自有业务（不改一行业务源码）

依赖已预装的 **`Blackbox Exporter`**（外部探测 HTTP/TCP 存活、5xx 与耗时）+ **`cAdvisor`**（容器 CPU/内存/OOM 与标准输出日志），任意旧项目均无需改造代码：

### 1. 将已有业务容器加入同一网络（跨主机业务可跳过此步）
```bash
docker network connect opspilot_opspilot-net my-web-app
```

### 2. 配置探测目标与告警规则并热重载
在 `deploy/prometheus/prometheus.yml` 的 `scrape_configs:` 下追加外部探活（TCP 业务改 `module: [tcp_connect]`）：
```yaml
  - job_name: "blackbox-my-web-app"
    metrics_path: /probe
    params: { module: [http_2xx] }
    static_configs:
      - targets: ["http://my-web-app:8080/"]
        labels: { service: "my-web-app", container: "my-web-app", env: "production" }
    relabel_configs:
      - { source_labels: [__address__], target_label: __param_target }
      - { source_labels: [__param_target], target_label: instance }
      - { target_label: __address__, replacement: blackbox-exporter:9115 }
```
在 `deploy/prometheus/alert_rules.yml` 追加告警（`service` / `container` 标签保持一致）：
```yaml
      - alert: MyWebAppProbeFailed
        expr: probe_success{service="my-web-app"} == 0
        for: 15s
        labels: { severity: critical, service: my-web-app, container: my-web-app, category: availability }
        annotations:
          summary: "业务 my-web-app 外部探活失败"
```
校验并零停机热加载：
```bash
docker exec opspilot-prometheus promtool check rules /etc/prometheus/alert_rules.yml
curl -X POST http://127.0.0.1:9090/-/reload
```

### 3. 补充 SOP 知识库与自愈白名单
- 在 `knowledge_base/` 新建 `06_my_web_app.md` 写明排查步骤与处置建议，**保存后 5 秒自动热重载**（无需重启）。
- 仅将**无状态应用容器**追加到 `.env` 的 `MANAGED_CONTAINERS=opspilot-demo-service,my-web-app` 后执行 `docker compose up -d opspilot-backend`；**MySQL/Redis 等有状态数据库不要加入白名单**，始终保持人工处理。

---

## 三、群聊交互、故障演练与日常维护

### 群聊交互速查（飞书 `@机器人` 或私聊）
- **自然语言直接问（只读核验）**：`你是谁`、`看看服务器现在负载和容器正常吗`、`最近一次故障什么原因`、`遇到 OOM 怎么查`
- **口语发起变更（秒弹确认按钮）**：`帮我把刚才那个故障修了吧`、`帮我关闭自愈功能`、`帮我清理 7 天前的历史记录`
- **快捷指令**：`状态` ｜ `活跃` ｜ `详情 <事件ID>` ｜ `审计` ｜ `执行 <提案ID>` ｜ `驳回 <提案ID>` ｜ `结单 <事件ID>` ｜ `开启自愈` / `关闭自愈` ｜ `清理历史 7`（或 `0`）｜ `绑定本群`

### 内置混沌故障演练脚本与维护命令
```bash
bash scripts/chaos/04_disk_pressure.sh       # 隔离目录满 -> 测试 AI 诊断 + 白名单自愈 / 按钮审批
bash scripts/chaos/05_service_down.sh        # 业务容器停服 -> 测试 Blackbox 探活 + 远程/原生拉起
bash scripts/chaos/03_http_5xx_storm.sh      # HTTP 5xx 错误风暴（另支持 01_cpu_spike / 02_memory_oom）
bash scripts/chaos/06_alert_storm.sh --fast  # 20 条复合告警风暴压测 -> 实测 95% 降噪率
bash scripts/chaos/cleanup_all.sh            # 一键恢复全部演练故障

# Linux 终端一行安全清理历史（不删活跃故障，自动 VACUUM 压缩 SQLite）
curl -X POST "http://127.0.0.1:8000/api/v1/maintenance/prune?days=7"

# 运行全部 18 项自动化回归测试
cd backend && PYTHONPATH=. pytest -v tests/test_opspilot.py
```

---

## 四、项目结构与延伸学习手册

- **[原生 Linux 与生产排障实战手册](docs/原生Linux与生产排障实战手册.md)**：面向日常学习与真实值班的纯原生 SRE 内功指南（宿主机 60 秒体检、`journalctl`/Docker 日志检索与安全 `truncate` 清理、CPU/OOM/磁盘/5xx/宕机/网络 6 大故障纯手工排查 SOP 与高频命令口袋表）。

```text
OpsPilot/
├── docker-compose.yml            # 一键编排 8 容器（含 Blackbox、内存限额与时区）
├── .env.example                  # 大模型、飞书长连接、风控护栏环境变量模板
├── deploy/                       # Prometheus / Alertmanager / Grafana 预置配置
├── backend/                      # FastAPI + SQLite + AI Agent + 飞书长连接 + 18 项单测
├── demo-service/                 # 模拟订单微服务靶机
├── knowledge_base/               # SOP-as-Code 排障手册（纯 Markdown，5s 自动热重载）
├── scripts/chaos/                # 7 个安全可控的混沌故障演练与清理脚本
└── docs/
    └── 原生Linux与生产排障实战手册.md
```
