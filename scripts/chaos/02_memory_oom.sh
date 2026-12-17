#!/usr/bin/env bash
# =====================================================================
# 演练 02：模拟内存泄漏与 OOM 风险（验证高内存告警 / 真实 OOMKilled 诊断）
# 用法：
#   普通高内存告警模式（安全，不杀容器）：bash scripts/chaos/02_memory_oom.sh
#   真实 OOMKilled 模式（触发内核强杀）： bash scripts/chaos/02_memory_oom.sh oom
# =====================================================================
set -euo pipefail

DEMO_URL="${DEMO_URL:-http://127.0.0.1:8001}"
MODE="${1:-high}"

if [[ "${MODE}" == "oom" ]]; then
  echo "[Chaos 02] 正在触发真实容器 OOMKilled（申请 225MB，超出 192MB 容器限额）..."
  curl -sS -X POST "${DEMO_URL}/internal/chaos/memory?mb=225&hold_seconds=120" || true
  echo ""
  echo "[Chaos 02] 容器应已触发内核 OOMKilled 并由 Docker 自动拉起，可查看 OpsPilot 告警与容器诊断！"
else
  echo "[Chaos 02] 正在注入内存持续上涨故障（申请 145MB / 限额 192MB，保持 120s）..."
  curl -fsS -X POST "${DEMO_URL}/internal/chaos/memory?mb=145&hold_seconds=120"
  echo ""
  echo "[Chaos 02] 已触发！约 15~25 秒后将触发 DemoServiceHighMemory 告警并由 AI 自动排障。"
fi
