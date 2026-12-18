# OpsPilot：云原生智能告警降噪与 AI 自动排障平台

[![Python 3.11+](https://img.shields.io/badge/Python-3.11+-3776AB.svg)](#)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688.svg)](#)
[![Docker Compose](https://img.shields.io/badge/Deploy-Docker%20Compose-2496ED.svg)](#)
[![Grafana 11](https://img.shields.io/badge/Dashboard-Grafana%2011-F46800.svg)](#)
[![Prometheus](https://img.shields.io/badge/Metrics-Prometheus%20%2B%20Alertmanager-E6522C.svg)](#)
[![AIOps](https://img.shields.io/badge/AIOps-Tool%20Calling%20%2B%20RAG-10B981.svg)](#)

**OpsPilot** 是一套轻量级、面向企业生产规范设计的云原生智能运维（SRE + AIOps）开源平台。

系统基于行业标准 **`Prometheus + Alertmanager + Grafana + Blackbox Exporter`** 可观测性底座，结合 **确定性只读取证 Agent + 自动监听 SOP 知识库 + 飞书/钉钉/企业微信双向 ChatOps**，完整打通企业 AIOps 闭环：

> **真实指标采集 → 三层告警收敛降噪 → AI 只读工具链取证 + SOP 定因 → 飞书卡片推送 / 白名单自愈 → 群内自由问答或一键点击卡片按钮安全执行 → Grafana 实时监控与 MTTR 统计**

***

## 系统架构

```mermaid
flowchart LR
    Biz["业务容器 / 自定义应用<br/>(零代码侵入 · Blackbox + cAdvisor)"] --> Prom["Prometheus + Blackbox + Node Exporter + cAdvisor"]
    Prom --> AM["Alertmanager"]
    AM -->|Webhook| Dedup["告警收敛降噪引擎<br/>指纹去重 + 时间窗口聚合"]
    Dedup --> Agent["AI 排障 Agent<br/>(兼容 OpenAI Tool Calling / Mock)"]
    SOP["SOP-as-Code 知识库<br/>(knowledge_base/*.md)"] -.->|BM25 检索| Agent
    Prom -.->|L0 只读 PromQL| Agent
    Biz -.->|L0 只读 Docker 状态与脱敏日志| Agent
    Agent --> Policy["分级修复提案 & 后台自动核销器<br/>(Auto-Verify Reconciler · 每 5s 巡检)"]
    Policy --> Graf["Grafana 11 预置大盘 (:3000)<br/>降噪率 / MTTR / 根因总览表"]
    Policy <--> Chat["双轨 ChatOps（飞书长连接 / 钉钉 / 企微）<br/>自然语言只读问答 · 交互卡片一键审批修复与清理"]
```

***

## 核心特性

1. **开箱即用的云原生可观测栈（Provisioning-as-Code）**
   - 一键拉起 `Prometheus + Alertmanager + Grafana + Blackbox Exporter + Node Exporter + cAdvisor`（全栈 8 容器），Grafana 启动自动装配数据源与 **2 张企业级预置大盘**，且默认预装 `Blackbox Exporter`，接入任意自有业务零代码改动。
2. **三层告警收敛降噪引擎**
   - 基于「指纹去重 + 同服务时间窗口关联聚合 + 严重度自动升级」，在 20 条复合告警风暴下可收敛为 1 条根因事件（**降噪率 95%**），避免告警洪峰打爆大模型 Token 预算。
3. **确定性只读取证（拒绝大模型幻觉）**
   - 严禁大模型凭空猜测：通过原生 OpenAI Function Calling 自主调用 5 类严格只读工具（PromQL 查询、容器 OOM/状态检查、自动脱敏日志拉取、磁盘巡检、SOP 检索），基于一手运行证据输出结构化根因报告。
   - 原生兼容所有 OpenAI 协议模型（DeepSeek / 阿里云百炼 Qwen / 智谱 GLM / 其他兼容端点），并内置**零成本 Mock 取证模式**，无 API Key 也能完整运行与调试。
4. **SOP-as-Code 自动监听知识库**
   - 运维排障手册直接以普通 Markdown 存放在 `knowledge_base/` 目录，采用中英混合分词 BM25 检索，零独立向量库负担；后端每 5 秒自动检测文件变动热重载，**修改保存即生效，无需执行任何重载命令**。
5. **双轨智能 ChatOps（飞书长连接 + 卡片按钮一键审批）+ 默认白名单 AI 自愈**
   - **飞书 WebSocket 长连接（零公网暴露）**：仅需填入企业自建应用 `App ID` 与 `App Secret`，单机器人统一收发消息与卡片，群内 `@机器人` 发任意消息即自动绑定该群并持久化，无需公网域名或暴露回调端口。
   - **企业级双轨安全路由**：日常巡检与排障支持**自然语言自由提问**（如“看看现在服务器负载和容器正常吗”、“最近一次故障是什么原因”），大模型自动调用 5 个只读 L0 工具核验真数据后以精简双列卡片回复；涉及故障修复、开关自愈、清理历史等**变更操作**时，严守安全红线不越权，自动弹出带二次确认弹窗的 **「✅ 确认执行 / ❌ 驳回 / 取消」交互卡片按钮**，点一下即可安全执行并原地刷新复检结果！
   - **默认白名单 AI 自动自愈 + 原生命令自动核销**：对低风险可逆动作（`clean_temp_logs`、`reset_demo_chaos`）与 `MANAGED_CONTAINERS` 托管无状态容器重启（`restart_container`）默认开启自动自愈（受 **容器白名单 + 300s 冷却期 + 每小时 3 次熔断** 三重保护），宿主机与有状态数据库始终转人工；运维亲手连服务器敲原生 Linux/Docker 命令后，后台 **Auto-Verify Reconciler** 同样会在 **5\~10 秒内自动感知恢复、复检闭环并统计 MTTR**。
6. **零自造 CLI · 全自动数据生命周期治理（TTL）**
   - 无需学习任何自造运维 CLI 工具：监控看 **Grafana**，通知与远程审批用 **飞书/钉钉/企微群**，系统级排查用原生 Linux/Docker 命令。
   - 内置 `DATA_RETENTION_DAYS=30` 自动过期淘汰与 SQLite `VACUUM` 空间回收，并支持在群里发 `清理历史 7`（或 `清理历史 0`）一键清理已闭环记录（绝不误删活跃故障）。

***

## 3 分钟快速启动

> 前置条件：Linux 服务器（建议 2 核 2G 及以上），已安装 Docker 与 Docker Compose 插件。详细环境安装、国内镜像加速与排坑说明请见 [部署与使用指南](docs/部署与使用指南.md)。

```bash
# 1. 克隆仓库
git clone https://github.com/renzituo96/OpsPilot.git
cd OpsPilot

# 2. 复制并按需编辑环境变量（不填 LLM_API_KEY 默认以零成本 mock 模式启动）
cp .env.example .env

# 3. 一键构建并拉起全部 8 个容器（含预装的 Blackbox Exporter）
docker compose up -d --build

# 4. 验证全部容器运行状态与后端健康
docker compose ps
curl -s http://127.0.0.1:8000/health
```

### 默认访问入口

| 服务                           | 访问地址                       | 默认凭据 / 说明                                   |
| :--------------------------- | :------------------------- | :------------------------------------------ |
| **Grafana 监控与 AIOps 大盘**     | `http://<服务器IP>:3000`      | 账号 `admin` / 密码 `opspilot123`（可在 `.env` 修改） |
| **OpsPilot 后端 API（Swagger）** | `http://<服务器IP>:8000/docs` | 开放全套 REST API 文档与调试界面                       |
| **Prometheus 监控面板**          | `http://<服务器IP>:9090`      | 实时查看采集目标、PromQL 与告警规则                       |
| **Alertmanager 告警队列**        | `http://<服务器IP>:9093`      | 查看告警分组与推送状态                                 |

***

## 双轨 ChatOps 群聊交互 & 维护速查

配置好飞书长连接（推荐：无需公网回调 URL，单机器人统一发告警 + 收消息 + 卡片按钮一键审批）或钉钉 / 企业微信回调后，值班人员直接在群里 `@机器人` 即可：

- **自然语言直接问（只读实时取证）**：如 `你是谁`、`看看现在服务器负载和容器正常吗`、`最近一次故障是什么原因`、`遇到 OOM 怎么排查`
- **口语变更自动弹按钮（防误操作）**：如 `帮我把刚才那个故障修了吧`、`帮我关闭自愈功能`、`帮我清理 7 天前的历史记录` → 秒弹带二次确认弹窗的飞书交互按钮卡片，点击即安全执行并原地更新结果
- **快捷指令（0 延迟直达）**：

| 群聊消息指令 | 功能说明 |
| :--- | :--- |
| **`执行 <提案ID>`**（或点卡片按钮） | 批准 AI 按白名单安全执行修复 + 自动健康复检并回传 MTTR |
| **`驳回 <提案ID> [原因]`**（或点按钮） | 否决不合适的 AI 方案，记录原因写入审计日志并消除待处置提醒 |
| **`结单 <事件ID> [备注]`** | 手动兜底关闭压测单或人工处理单，并统计 MTTR |
| **`活跃`** / **`状态`** | 查看当前待处置活跃故障，或告警降噪率 / MTTR / 自愈策略总览 |
| **`详情 <事件ID>`** / **`审计 [事件ID]`** | 查看完整 AI 证据链与只读工具调用记录，或查询专属审计时间线 |
| **`开启自愈`** / **`关闭自愈`** | 运行时一键开关白名单 AI 自动自愈 |
| **`清理历史 <天数>`**（如 `清理历史 7` / `0`） | 安全清理超期**已闭环**历史数据并回收 SQLite 空间（绝不误删活跃故障） |
| **`绑定本群`** / **`在吗`** / **`帮助`** | 绑定或切换飞书默认告警推送群、确认在线状态与指令速查 |

> **Linux 终端手动清理历史数据（无需群机器人）**：
> ```bash
> # 清理 7 天前已闭环历史（保留活跃故障并自动执行 SQLite VACUUM 回收空间）
> curl -X POST "http://127.0.0.1:8000/api/v1/maintenance/prune?days=7"
> # 一键清空全部已闭环演练记录（days=0）
> curl -X POST "http://127.0.0.1:8000/api/v1/maintenance/prune?days=0"
> ```

***

## 内置混沌故障演练脚本

项目自带模拟企业业务靶机 (`demo-service`) 与 7 个安全可控的独立演练脚本，方便快速验证全链路闭环：

```bash
bash scripts/chaos/04_disk_pressure.sh         # 隔离日志目录满 -> 验证 AI 取证 + 白名单自愈 / 卡片审批 / 原生 rm 核销
bash scripts/chaos/05_service_down.sh          # 核心业务容器宕机 -> 验证 P0 告警 + Blackbox 探活 + 远程/原生重启核销
bash scripts/chaos/03_http_5xx_storm.sh        # 接口 HTTP 5xx 错误风暴 -> 验证数据库连接池报错日志定因
bash scripts/chaos/01_cpu_spike.sh             # 业务容器 CPU 打满 -> 验证 PromQL 指标与日志联动分析
bash scripts/chaos/02_memory_oom.sh            # 高内存告警（附加参数 oom 可触发真实内核 OOMKilled）
bash scripts/chaos/06_alert_storm.sh --fast    # 告警风暴压测（5 秒连发 20 条关联告警 -> 实测 95% 降噪率）
bash scripts/chaos/cleanup_all.sh              # 一键清理全部演练故障，恢复干净状态
```

***

## 完整文档索引

- **[部署与使用指南](docs/部署与使用指南.md)**：服务器准备、国内镜像加速、多厂商大模型 API 配置、飞书长连接与交互卡片按钮对接、钉钉/企微回调、Linux 手动清理与排坑 FAQ。
- **[原生 Linux 与生产排障实战手册](docs/原生Linux与生产排障实战手册.md)**：不依赖 AI 的 SRE 硬核内功手册——宿主机 60 秒体检、原生日志检索与安全 `truncate` 清理、CPU/OOM/磁盘/5xx/宕机/网络 6 大真实生产故障纯手工排障 SOP 与高频命令口袋表。
- **[接入自定义业务指南](docs/接入自定义业务指南.md)**：**100% 零代码侵入**接入任意已有业务（依托 `cAdvisor` + Docker 日志 + `Blackbox Exporter` 外部黑盒探活与官方中间件 Exporter），全程不改业务源代码一行。
- **[架构与设计说明](docs/架构与设计说明.md)**：项目目录结构、核心数据流、告警收敛算法、双轨安全路由、飞书长连接与卡片回调原理、防幻觉取证与 Auto-Verify Reconciler 机制。

***

## 项目目录结构

```text
OpsPilot/
├── docker-compose.yml              # 一键编排 8 个核心容器（含 Blackbox、资源上限与时区配置）
├── .env.example                    # 大模型 API、安全风控、保留策略、ChatOps 环境变量模板
├── deploy/                         # 监控与可视化基础设施配置（Configuration-as-Code）
│   ├── prometheus/                 # prometheus.yml（含黑盒探活）与 10 条企业级告警规则
│   ├── alertmanager/               # 告警分组与 Webhook 路由配置
│   └── grafana/                    # 数据源与 2 张开箱即用企业大盘自动装配
├── backend/                        # OpsPilot 核心后端（FastAPI + SQLite + AI Agent + ChatOps）
│   ├── app/                        # api / core / db / agent / remediation / notify
│   └── tests/                      # 全链路自动化测试套件（pytest）
├── demo-service/                   # 模拟企业订单微服务（暴露 /metrics 与真实错误日志）
├── knowledge_base/                 # SOP-as-Code 运维排障手册（纯 Markdown，修改自动热重载）
├── scripts/
│   └── chaos/                      # 7 个独立混沌故障演练与一键清理脚本
└── docs/                           # 部署使用、零代码接入与架构设计文档
```
