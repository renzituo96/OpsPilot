#!/usr/bin/env bash
# =====================================================================
# 一键清理脚本：恢复全部故障演练状态，保持云服务器干净无残留
# 用法：bash scripts/chaos/cleanup_all.sh
# =====================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CHAOS_DIR="${CHAOS_DIR:-${PROJECT_ROOT}/data/chaos_disk}"
CONTAINER_NAME="${CONTAINER_NAME:-opspilot-demo-service}"
DEMO_URL="${DEMO_URL:-http://127.0.0.1:8001}"

echo "[Cleanup] 1/3 检查并确保业务容器 ${CONTAINER_NAME} 处于运行状态..."
if command -v docker >/dev/null 2>&1; then
  if docker ps -a --format '{{.Names}}' | grep -qx "${CONTAINER_NAME}"; then
    docker start "${CONTAINER_NAME}" >/dev/null 2>&1 || true
    sleep 2
  fi
fi

echo "[Cleanup] 2/3 重置 demo-service 内部 CPU / 内存 / HTTP 5xx 故障开关..."
curl -sS -X POST "${DEMO_URL}/internal/chaos/reset" || echo "  (提示: demo-service 暂未监听本地 8001 端口，已跳过 HTTP 重置)"
echo ""

echo "[Cleanup] 3/3 清理隔离磁盘演练目录中的临时大文件..."
if [[ -d "${CHAOS_DIR}" ]]; then
  rm -f "${CHAOS_DIR}"/*.log "${CHAOS_DIR}"/*.tmp 2>/dev/null || true
fi

echo "[Cleanup] 全部演练故障已清理完毕！约 15~30 秒后活跃告警将自动恢复为 Resolved。"
