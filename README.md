# OpsPilot：云原生智能告警降噪与 AI 自动排障平台

[![Python 3.11+](https://img.shields.io/badge/Python-3.11+-3776AB.svg)](#)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688.svg)](#)
[![Docker Compose](https://img.shields.io/badge/Deploy-Docker%20Compose-2496ED.svg)](#)
[![Grafana 11](https://img.shields.io/badge/Dashboard-Grafana%2011-F46800.svg)](#)
[![Prometheus](https://img.shields.io/badge/Metrics-Prometheus%20%2B%20Alertmanager-E6522C.svg)](#)
[![AIOps](https://img.shields.io/badge/AIOps-Tool%20Calling%20%2B%20RAG-10B981.svg)](#)

**OpsPilot** 是一套轻量级、面向企业生产规范设计的云原生智能运维（SRE + AIOps）开源平台。

系统基于行业标准 **`Prometheus + Alertmanager + Grafana`** 可观测性底座，结合 **确定性只读取证 Agent + SOP-as-Code 知识库 + 后台自动核销巡检器（Auto-Verify Reconciler）**，完整打通企业 AIOps 闭环：

> **真实指标采集 → 三层告警收敛降噪 → AI 只读工具链取证 + SOP 知识库定因 → Grafana 实时大盘 + `ops` 单一原生修复命令 → 后台自动复检核销与 MTTR 统计**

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
    Policy --> CLI["全局 SRE 命令行 ops<br/>活跃视图 / 单一原生命令 / 审计过滤"]
    Policy -.->|可选| Chat["ChatOps 通知<br/>飞书 / 钉钉 / 企业微信"]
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
4. **SOP-as-Code 轻量运维知识库**
   - 运维排障手册直接以普通 Markdown 存放在 `knowledge_base/` 目录，采用中英混合分词 BM25 检索，零独立向量库负担，支持 `ops kb reload` 热重载。
5. **默认开启白名单 AI 自愈 + 人工原生自动核销双保险**
   - **白名单 AI 自动自愈（默认开启）**：对低风险可逆动作（`clean_temp_logs`、`reset_demo_chaos`）与 `MANAGED_CONTAINERS` 托管白名单内的无状态容器重启（`restart_container`）自动执行安全修复与健康复检，全程受 **容器白名单 + 300 秒冷却期 + 每小时 3 次熔断上限** 三重保护；宿主机与未托管数据库等 `manual_escalation` 始终严格转人工处理。
   - **随时切回纯人工原生执行（`ops auto off`）**：关闭自动自愈后，`ops` 直接给出唯一透明的原生 Linux / Docker 命令，亲手执行后后台 **Auto-Verify Reconciler** 在 **5\~10 秒内自动复检、核销提案并统计 MTTR**。
6. **清爽视图分层与数据生命周期治理（TTL）**
   - `ops` 默认只展示当前**活跃/待处置**故障，告别刷屏；历史记录分流至紧凑的 `ops history`，支持 `ops audit <事件ID>` 精准查单条故障时间线。
   - 内置 `DATA_RETENTION_DAYS=30` 自动过期淘汰与 `ops prune` 手动安全清理（自动执行 SQLite `VACUUM` 回收空间，绝不误删活跃故障）。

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

# 4. （推荐）注册全局 ops 快捷命令，任意目录直接输入 ops 使用
chmod +x scripts/ops_cli.sh scripts/chaos/*.sh
ln -sf "$(pwd)/scripts/ops_cli.sh" /usr/local/bin/ops

# 5. 验证服务状态
docker compose ps
ops stats
```

### 默认访问入口

| 服务                           | 访问地址                       | 默认凭据 / 说明                                   |
| :--------------------------- | :------------------------- | :------------------------------------------ |
| **Grafana 监控与 AIOps 大盘**     | `http://<服务器IP>:3000`      | 账号 `admin` / 密码 `opspilot123`（可在 `.env` 修改） |
| **OpsPilot 后端 API（Swagger）** | `http://<服务器IP>:8000/docs` | 开放全套 REST API 文档与调试界面                       |
| **Prometheus 监控面板**          | `http://<服务器IP>:9090`      | 实时查看采集目标、PromQL 与告警规则                       |
| **Alertmanager 告警队列**        | `http://<服务器IP>:9093`      | 查看告警分组与推送状态                                 |

***

## SRE 命令行工具 (`ops`) 速查

```bash
ops help                       # 显示全部 ops 命令及常见使用场景对照
ops                            # 只看当前【活跃/待处置】故障卡片与唯一原生修复命令
ops history [条数]              # 紧凑查看已闭环历史记录（默认最近 10 条）
ops show <事件ID>               # 查看完整 AI 根因报告与每一步只读取证工具链
ops reject <提案ID> [原因]      # 【否决 AI 方案】认为 AI 建议不合适时驳回提案，消除提醒并留痕
ops resolve <事件ID> [备注]     # 【人工兜底结单】压测模拟单或特殊人工单未自动关闭时，手动关单算 MTTR
ops audit [条数|事件ID]         # 查看审计日志（默认 10 条；传 INC-xxx 精准查单条故障时间线）
ops prune <保留天数>            # 安全清理已闭环历史并回收空间（如 ops prune 7；传 0 清全部已闭环）
ops stats                      # 查看告警降噪率、MTTR 与大模型引擎运行总览
ops auto on|off                # 动态开关白名单 AI 自动自愈（默认开启；宿主机/未托管服务始终人工处理）
ops kb / ops kb reload         # 查看或热重载 knowledge_base/*.md 排障知识库
```

***

## 内置混沌故障演练脚本

项目自带模拟企业业务靶机 (`demo-service`) 与 7 个安全可控的独立演练脚本，方便快速验证全链路闭环：

```bash
bash scripts/chaos/04_disk_pressure.sh         # 隔离日志目录满 -> 验证 AI 取证 + 原生 rm -f 自动核销
bash scripts/chaos/05_service_down.sh          # 核心业务容器宕机 -> 验证 P0 告警 + 原生 docker restart 自动核销
bash scripts/chaos/03_http_5xx_storm.sh        # 接口 HTTP 5xx 错误风暴 -> 验证数据库连接池报错日志定因
bash scripts/chaos/01_cpu_spike.sh             # 业务容器 CPU 打满 -> 验证 PromQL 指标与日志联动分析
bash scripts/chaos/02_memory_oom.sh            # 高内存告警（附加参数 oom 可触发真实内核 OOMKilled）
bash scripts/chaos/06_alert_storm.sh --fast    # 告警风暴压测（5 秒连发 20 条关联告警 -> 实测 95% 降噪率）
bash scripts/chaos/cleanup_all.sh              # 一键清理全部演练故障，恢复干净状态
```

***

## 完整文档索引

- **[部署与使用指南](docs/部署与使用指南.md)**：服务器准备、国内镜像加速、多厂商大模型 API 配置、`ops` 实操示范、ChatOps 通知接入与常见问题排查。
- **[接入自定义业务指南](docs/接入自定义业务指南.md)**：**100% 零代码侵入**接入任意已有业务（依托 `cAdvisor` + Docker 日志 + `Blackbox Exporter` 外部黑盒探活与官方中间件 Exporter），全程不改业务源代码一行。
- **[架构与设计说明](docs/架构与设计说明.md)**：项目目录结构、核心数据流、告警收敛算法、防幻觉取证机制、Auto-Verify Reconciler 原理与资源预算。

***

## 项目目录结构

```text
OpsPilot/
├── docker-compose.yml              # 一键编排 7 个核心容器（含资源上限与时区配置）
├── .env.example                    # 大模型 API、安全风控、保留策略、ChatOps 环境变量模板
├── deploy/                         # 监控与可视化基础设施配置（Configuration-as-Code）
│   ├── prometheus/                 # prometheus.yml 与 10 条企业级告警规则
│   ├── alertmanager/               # 告警分组与 Webhook 路由配置
│   └── grafana/                    # 数据源与 2 张开箱即用企业大盘自动装配
├── backend/                        # OpsPilot 核心后端（FastAPI + SQLite + AI Agent + Reconciler）
│   ├── app/                        # api / core / db / agent / remediation / notify
│   └── tests/                      # 全链路自动化测试套件（pytest）
├── demo-service/                   # 模拟企业订单微服务（暴露 /metrics 与真实错误日志）
├── knowledge_base/                 # SOP-as-Code 运维排障手册（纯 Markdown，支持热重载）
├── scripts/
│   ├── ops_cli.sh                  # 全局 SRE 运维命令行工具（ops）
│   └── chaos/                      # 7 个独立混沌故障演练与一键清理脚本
└── docs/                           # 部署使用、业务接入与架构设计文档
```
