#!/usr/bin/env bash
# =====================================================================
# 演练 05：模拟核心业务容器宕机/异常停止（验证服务不可达告警与审批重启自愈）
# 用法：bash scripts/chaos/05_service_down.sh
# =====================================================================
set -euo pipefail

CONTAINER_NAME="${CONTAINER_NAME:-opspilot-demo-service}"

echo "[Chaos 05] 正在停止业务容器 ${CONTAINER_NAME}，模拟服务宕机..."
docker stop "${CONTAINER_NAME}" >/dev/null
echo "[Chaos 05] 容器已停止！约 15~25 秒后将触发 DemoServiceDown 严重告警。"
echo "           请在 Grafana (:3000) 或飞书/钉钉值班群查看 AI 诊断与自愈闭环（关闭自愈时可在群里回复「执行 <提案ID>」远程拉起，或手动 docker restart）。"
