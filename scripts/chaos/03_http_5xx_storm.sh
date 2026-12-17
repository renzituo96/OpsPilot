#!/usr/bin/env bash
# =====================================================================
# 演练 03：模拟接口 HTTP 5xx 错误风暴与高延迟（验证业务日志取证定位根因）
# 用法：bash scripts/chaos/03_http_5xx_storm.sh [持续秒数，默认 60]
# =====================================================================
set -euo pipefail

DEMO_URL="${DEMO_URL:-http://127.0.0.1:8001}"
DURATION="${1:-60}"

echo "[Chaos 03] 开启 demo-service HTTP 500 错误注入（错误率 85%，延迟 1200ms，持续 ${DURATION}s）..."
curl -fsS -X POST "${DEMO_URL}/internal/chaos/http5xx?rate=0.85&latency_ms=1200&duration=${DURATION}"
echo ""

echo "[Chaos 03] 正在持续发送模拟用户请求以触发 5xx 错误率告警（共 35 次）..."
for i in $(seq 1 35); do
  code=$(curl -s -o /dev/null -w "%{http_code}" "${DEMO_URL}/api/orders" || echo "000")
  printf "\r  -> 请求 %2d/35 | HTTP 状态码: %s" "${i}" "${code}"
  sleep 0.6
done
echo ""
echo "[Chaos 03] 流量回放完成！约 15~25 秒后 OpsPilot 将收到 DemoServiceHighErrorRate / HighLatency 告警并拉取报错日志定因。"
