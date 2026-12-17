#!/usr/bin/env bash
# =====================================================================
# 演练 01：模拟业务容器 CPU 打满（验证高 CPU 告警与 AI 指标/日志取证）
# 用法：bash scripts/chaos/01_cpu_spike.sh [持续秒数，默认 90]
# =====================================================================
set -euo pipefail

DEMO_URL="${DEMO_URL:-http://127.0.0.1:8001}"
DURATION="${1:-90}"

echo "[Chaos 01] 正在向 ${DEMO_URL} 注入 CPU 飙升故障（持续 ${DURATION}s）..."
curl -fsS -X POST "${DEMO_URL}/internal/chaos/cpu?duration=${DURATION}&workers=2"
echo ""
echo "[Chaos 01] 已触发！约 20~30 秒后 Prometheus 将触发 DemoServiceHighCPU 告警并推送至 OpsPilot。"
echo "           如需提前恢复，可执行: bash scripts/chaos/cleanup_all.sh"
