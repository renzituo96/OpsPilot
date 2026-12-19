# OpsPilot：云原生智能告警降噪与 AI 排障平台

[![Python 3.11+](https://img.shields.io/badge/Python-3.11+-3776AB.svg)](#)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688.svg)](#)
[![Docker Compose](https://img.shields.io/badge/Deploy-Docker%20Compose-2496ED.svg)](#)
[![Grafana 11](https://img.shields.io/badge/Dashboard-Grafana%2011-F46800.svg)](#)
[![Prometheus](https://img.shields.io/badge/Metrics-Prometheus%20%2B%20Alertmanager-E6522C.svg)](#)

纯净、轻量的云原生 SRE + AIOps 开源平台：基于 `Prometheus + Alertmanager + Grafana + Blackbox Exporter + cAdvisor + Node Exporter`，结合 **AI 只读取证 Agent + 自动监听 SOP 知识库 + 飞书长连接双轨 ChatOps**，开箱即接自有真实业务。

```mermaid
flowchart LR
    Biz["你的任意业务容器 / 接口<br/>(零代码 · Blackbox + cAdvisor)"] --> Prom["Prometheus + Blackbox + Node/cAdvisor"]
    Prom --> AM["Alertmanager"] -->|Webhook| Dedup["三层告警收敛降噪<br/>(20->1 · 降噪 95%)"]
    Dedup --> Agent["AI 只读取证 Agent<br/>(OpenAI Tool Calling / Mock)"]
    SOP["knowledge_base/*.md<br/>(BM25 · 5s 自动热重载)"] -.-> Agent
    Prom & Biz -.->|4 类只读 L0 工具| Agent
    Agent --> Policy["白名单容器自愈 & 后台自动核销器<br/>(冷却 300s / 熔断 3次/h)"]
    Policy --> Graf["Grafana 11 双大盘 (:3000)"]
    Policy <--> Chat["飞书长连接 / 钉钉 / 企微<br/>自然语言问答 · 卡片按钮一键审批"]
```

### 核心特性

- **纯净开箱即用**：一键拉起 7 个纯生产监控与 AIOps 容器（零测试靶机占位），Grafana 自动装配 2 张通用大盘，预装 `Blackbox Exporter` 零代码探测任意业务。
- **防幻觉只读取证**：告警经指纹去重 + 120s 窗口聚合后，AI 通过 4 类只读 L0 工具核验真实 Prometheus 指标、容器状态、脱敏日志与 SOP 手册后输出根因；兼容任意 OpenAI 协议模型，无 Key 自动降级零成本 `mock` 真取证模式。
- **双轨安全 ChatOps**：飞书企业自建应用 **WebSocket 长连接**（无需公网域名/回调端口），日常自然语言随便问（只读查真数据）；涉及重启容器、开关自愈、清理历史记录等变更自动弹出带二次确认的**飞书交互卡片按钮**，点击即安全执行并原地刷新结果。
- **白名单容器自愈 + 原生核销**：仅允许对 `.env` 中 `MANAGED_CONTAINERS` 明确托管的无状态容器执行受控重启（受白名单 + 300s 冷却 + 3次/h 熔断保护；宿主机/磁盘/数据库永不自动变更）；亲手执行 `docker restart` 后，后台巡检器 5\~10 秒内自动复检闭环并统计 MTTR。
- **自动知识库与数据治理**：`knowledge_base/*.md` 修改后 5 秒自动热重载；`DATA_RETENTION_DAYS=30` 自动淘汰超期已闭环记录并 `VACUUM` 压缩 SQLite，亦支持在群里随时发 `清理历史 7`（或 `0`）安全清理。

***

## 一、快速开始

> **环境要求：需提前安装 Docker（含 Docker Compose 插件）**

### 1. 克隆项目并配置 `.env`

```bash
git clone https://github.com/renzituo96/OpsPilot.git /opt/opspilot
cd /opt/opspilot && cp .env.example .env && chmod 600 .env
```

按需编辑 `.env`（常用项均已留空直接填写即可；**全部留空也能以零成本 `mock` 模式正常启动**）：

```ini
# 1) 接入大模型（DeepSeek / 通义千问 / 智谱等 OpenAI 兼容接口；填上 Key 即自动启用）
LLM_BASE_URL=https://api.deepseek.com/v1
LLM_MODEL=deepseek-chat
LLM_API_KEY=sk-你的密钥

# 2) 接入飞书长连接机器人（推荐，无需公网域名/端口；钉钉/企微备选见 .env.example）
FEISHU_APP_ID=cli_你的AppID
FEISHU_APP_SECRET=你的AppSecret

# 3) 按需填写允许自动重启的无状态业务容器名（数据库切勿填入）
MANAGED_CONTAINERS=
```

> 国内服务器如拉取镜像超时，取消 `.env` 底部「2.4 国内云服务器镜像加速覆盖」几行 `#` 注释即可。

### 2. 一键启动全部 7 个容器

```bash
docker compose up -d --build
docker compose ps
curl -s http://127.0.0.1:8000/health
```

| 服务                            | 访问地址                       | 默认凭据 / 说明                             |
| :---------------------------- | :------------------------- | :------------------------------------ |
| **Grafana 监控与 AIOps 大盘**      | `http://<服务器IP>:3000`      | `admin` / `opspilot123`（可在 `.env` 修改） |
| **OpsPilot API & Swagger**    | `http://<服务器IP>:8000/docs` | 全套 REST 接口与调试界面                       |
| **Prometheus / Alertmanager** | `:9090` / `:9093`          | 采集目标、告警规则与推送状态                        |

### 3. （可选）2 分钟绑定飞书双向长连接

1. 打开 [飞书开放平台](https://open.feishu.cn/app) 创建企业自建应用 → 开启 **「机器人」** 能力 → 开通权限：`im:message`、`im:message:send_as_bot`、`im:message.group_at_msg:readonly`（私聊加 `im:message.p2p_msg:readonly`）。
2. 将 `App ID` / `App Secret` 填入 `.env` 并启动后端，然后回到飞书 **「事件与回调」**：
   - **事件配置**：选 **使用长连接接收事件** 保存 → 添加 `接收消息 v2.0 (im.message.receive_v1)`。
   - **回调配置**：选 **使用长连接接收回调** 保存 → 添加 `卡片回传交互 (card.action.trigger)`。
3. 发布版本并把机器人拉进值班群，群里发一句 **`@机器人 在吗`** 即自动永久绑定该群为默认推送目标。

***

## 二、3 步零代码接入自有业务（不改一行业务源码）

依托已预装的 **`Blackbox Exporter`**（外部探测 HTTP/TCP 存活、状态码与耗时）+ **`cAdvisor`**（宿主机全部 Docker 容器 CPU/内存/OOM 与标准输出日志），任何旧业务均无需修改代码：

### 1. 将已有业务容器加入同一网络（跨主机业务可跳过）

```bash
docker network connect opspilot_opspilot-net my-web-app
```

### 2. 在 `prometheus.yml` 追加探活目标并热重载

打开 `deploy/prometheus/prometheus.yml`，按业务类型填写探测目标（通用告警规则 `ServiceProbeFailed` / `ServiceSlowResponse` / `ContainerHighCPU` / `ContainerHighMemory` / `ContainerOOMKilled` 均已内置，**无需手写重复规则**）：

> **避坑提醒（必看）**：`blackbox-http` 使用严格 `http_2xx` 校验，**只有返回 HTTP `200~299` 才算在线，切勿给所有服务都照抄 `/health`**！
> - **前端 / 有健康接口的 HTTP 服务**：填返回 `200` 的路径（如 `http://my-web:80/`、`http://my-api:8080/health` 或 `/actuator/health`）。
> - **无 `/health` 且根路径返回 `404/401` 的后端**：改填任意免登录轻量只读 GET 接口（如字典/分类/版本号接口），或改走下方 `blackbox-tcp` 探测端口。
> - **MySQL / Redis / MQ 等非 HTTP 中间件**：必须走 `blackbox-tcp`（`module: [tcp_connect]`），只填 `容器名:端口`（如 `my-mysql:3306`）。

```yaml
# 1) HTTP 服务（追加到 blackbox-http 的 static_configs 下，须确保该路径返回 HTTP 200）
      - targets: ["http://my-web:80/"]
        labels: { service: "my-web", container: "my-web", env: "production" }
      - targets: ["http://my-api:8080/health"]      # 若无 /health，改为实际返回 200 的轻量 GET 接口
        labels: { service: "my-api", container: "my-api", env: "production" }

# 2) MySQL / Redis 等 TCP 服务（取消 prometheus.yml 中 blackbox-tcp 注释并填写 容器名:端口）
      - targets: ["my-mysql:3306"]
        labels: { service: "my-mysql", container: "my-mysql", env: "production" }
```

执行零停机热加载并验证全部目标 `probe_success == 1`：

```bash
curl -X POST http://127.0.0.1:9090/-/reload
curl -s 'http://127.0.0.1:9090/api/v1/query?query=probe_success' | python3 -m json.tool
```

### 3. 按需配置白名单与专属业务 SOP

- **托管容器白名单**：仅将**无状态应用容器**填入 `.env` 的 `MANAGED_CONTAINERS=my-web-app,my-api` 后执行 `docker compose up -d opspilot-backend`；**MySQL/Redis 等有状态数据库不要加入白名单**，始终保持人工处理。
- **专属业务 SOP（可选）**：在 `knowledge_base/` 新增 `06_my_web_app.md` 写明排查规范，**保存后 5 秒自动热重载**（无需重启）。
- 完整多场景接入（TCP/跨主机）、SOP 编写技巧与自愈护栏调优详见 **[平台接入与进阶配置指南](docs/平台接入与进阶配置指南.md)**。

***

## 三、群聊交互与日常维护

### 飞书群聊交互速查（`@机器人` 或私聊）

- **自然语言直接问（只读核验）**：`你是谁`、`看看服务器现在负载和容器正常吗`、`最近一次故障什么原因`、`遇到 OOM 怎么查`
- **口语发起变更（秒弹确认按钮）**：`帮我把刚才那个故障修了吧`、`帮我关闭自愈功能`、`帮我清理 7 天前的历史记录`
- **快捷指令**：`状态` ｜ `活跃` ｜ `详情 <事件ID>` ｜ `审计` ｜ `执行 <提案ID>` ｜ `驳回 <提案ID>` ｜ `结单 <事件ID>` ｜ `开启自愈` / `关闭自愈` ｜ `清理历史 7`（或 `0`）｜ `绑定本群`

### 常用维护与测试命令

```bash
# 一键清理 7 天前已闭环历史记录并压缩 SQLite（保留活跃故障；days=0 清空全部已闭环历史）
curl -X POST "http://127.0.0.1:8000/api/v1/maintenance/prune?days=7"

# 校验 Prometheus 规则并零停机热重载
docker exec opspilot-prometheus promtool check rules /etc/prometheus/alert_rules.yml
curl -X POST http://127.0.0.1:9090/-/reload

# 运行全部自动化回归测试
cd backend && PYTHONPATH=. pytest -v tests/test_opspilot.py
```

***

## 四、项目结构与配套文档

```text
OpsPilot/
├── docker-compose.yml            # 一键编排 7 个纯生产可观测与 AIOps 容器
├── .env.example                  # 大模型、飞书长连接、白名单风控环境变量模板（需填项全留空）
├── deploy/                       # Prometheus / Alertmanager / Grafana 预置配置
├── backend/                      # FastAPI + SQLite + AI Agent + 飞书长连接 + 自动化测试
├── knowledge_base/               # 5 篇通用云原生 SOP 手册（纯 Markdown，5s 自动热重载）
└── docs/
    └── 平台接入与进阶配置指南.md
```
