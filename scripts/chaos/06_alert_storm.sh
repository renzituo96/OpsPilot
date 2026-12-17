#!/usr/bin/env bash
# =====================================================================
# 演练 06：模拟企业级告警风暴（实测并量化告警收敛降噪率）
# 用法：
#   快速压测降噪模式（推荐面试/压测，5秒连发20条关联+重复告警）：
#     bash scripts/chaos/06_alert_storm.sh --fast
#   真实多故障并发模式（同时触发 CPU + 5xx + 磁盘）：
#     bash scripts/chaos/06_alert_storm.sh
# =====================================================================
set -euo pipefail

OPSPILOT_URL="${OPSPILOT_URL:-http://127.0.0.1:8000}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="${1:---fast}"

if [[ "${MODE}" == "--fast" ]]; then
  echo "[Chaos 06] 启动快速告警风暴压测：向 OpsPilot 连续推送 20 条关联与重复告警..."
  NOW_ISO="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

  for round in 1 2 3 4 5; do
    payload=$(cat <<EOF
{
  "receiver": "opspilot-webhook",
  "status": "firing",
  "alerts": [
    {
      "status": "firing",
      "labels": {
        "alertname": "DemoServiceHighCPU",
        "severity": "warning",
        "service": "demo-service",
        "container": "opspilot-demo-service",
        "category": "cpu"
      },
      "annotations": {
        "summary": "业务服务 demo-service CPU 使用率持续偏高",
        "description": "压测轮次 ${round}: CPU 使用率达到 92.4%"
      },
      "startsAt": "${NOW_ISO}",
      "fingerprint": "storm-cpu-demo-001"
    },
    {
      "status": "firing",
      "labels": {
        "alertname": "DemoServiceHighLatency",
        "severity": "warning",
        "service": "demo-service",
        "container": "opspilot-demo-service",
        "category": "latency"
      },
      "annotations": {
        "summary": "业务服务 demo-service 接口 P95 延迟超过 1s",
        "description": "压测轮次 ${round}: P95 响应耗时 2.45s"
      },
      "startsAt": "${NOW_ISO}",
      "fingerprint": "storm-latency-demo-002"
    },
    {
      "status": "firing",
      "labels": {
        "alertname": "DemoServiceHighErrorRate",
        "severity": "critical",
        "service": "demo-service",
        "container": "opspilot-demo-service",
        "category": "http_5xx"
      },
      "annotations": {
        "summary": "业务服务 demo-service 接口 5xx 错误率飙升",
        "description": "压测轮次 ${round}: 近 1 分钟 HTTP 5xx 错误率达到 68%"
      },
      "startsAt": "${NOW_ISO}",
      "fingerprint": "storm-5xx-demo-003"
    },
    {
      "status": "firing",
      "labels": {
        "alertname": "DemoServiceHighMemory",
        "severity": "critical",
        "service": "demo-service",
        "container": "opspilot-demo-service",
        "category": "memory"
      },
      "annotations": {
        "summary": "业务服务 demo-service 内存使用率过高",
        "description": "压测轮次 ${round}: 内存使用率达到 84%"
      },
      "startsAt": "${NOW_ISO}",
      "fingerprint": "storm-mem-demo-004"
    }
  ]
}
EOF
)
    resp=$(curl -fsS -X POST "${OPSPILOT_URL}/api/v1/alerts/webhook" \
      -H "Content-Type: application/json" \
      -d "${payload}")
    echo "  -> 第 ${round}/5 批（4 条告警）已推送: ${resp}"
    sleep 0.5
  done

  echo ""
  echo "[Chaos 06] 20 条风暴告警发送完毕！请在 Grafana (:3000) 或运行 ops stats 查看【告警降噪率】（20 -> 1 = 95%），压测结束可运行 ops resolve <事件ID> 结单。"
else
  echo "[Chaos 06] 启动真实多故障并发演练（CPU + 5xx + 磁盘压力）..."
  bash "${SCRIPT_DIR}/01_cpu_spike.sh" 90
  bash "${SCRIPT_DIR}/04_disk_pressure.sh" 105
  bash "${SCRIPT_DIR}/03_http_5xx_storm.sh" 60
  echo "[Chaos 06] 多源真实故障已并发注入，请观察 OpsPilot 如何将其收敛为单条 Incident 并统一诊断！"
fi
