#!/usr/bin/env bash
# =====================================================================
# 演练 04：模拟业务临时日志目录磁盘占满（安全隔离目录，不伤害宿主机根分区）
# 用法：bash scripts/chaos/04_disk_pressure.sh [大小MB，默认 110]
# =====================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CHAOS_DIR="${CHAOS_DIR:-${PROJECT_ROOT}/data/chaos_disk}"
SIZE_MB="${1:-110}"

mkdir -p "${CHAOS_DIR}"
TARGET_FILE="${CHAOS_DIR}/order_debug_dump_$(date +%Y%m%d_%H%M%S).log"

echo "[Chaos 04] 正在安全隔离目录 ${CHAOS_DIR} 生成 ${SIZE_MB}MB 临时大日志文件..."
dd if=/dev/zero of="${TARGET_FILE}" bs=1M count="${SIZE_MB}" status=none

echo "[Chaos 04] 已生成: ${TARGET_FILE}"
echo "           约 15~25 秒后将触发 DemoServiceTempDiskHigh 告警。"
echo "           请在 Grafana (:3000) 或飞书/钉钉值班群查看 AI 诊断与自动自愈结果（关闭自愈时可直接在群里回复「执行 <提案ID>」或手动 rm 清理）。"
