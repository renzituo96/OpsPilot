#!/usr/bin/env bash
# OpsPilot SQLite 在线热备份脚本（不锁表、不中断服务，默认保留最近 7 份）
# 用法：bash scripts/backup_sqlite.sh [保留天数，默认 7]
# 定时示例（每天凌晨 03:30 自动备份）：
#   30 3 * * * cd /opt/opspilot && bash scripts/backup_sqlite.sh 7 >> /var/log/opspilot-backup.log 2>&1

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
KEEP_DAYS="${1:-7}"

DB_FILE="${PROJECT_DIR}/data/opspilot/opspilot.db"
BACKUP_DIR="${PROJECT_DIR}/data/backups"
TS="$(date +%Y%m%d_%H%M%S)"
OUT_FILE="${BACKUP_DIR}/opspilot_${TS}.db"

if [ ! -f "${DB_FILE}" ]; then
  echo "[ERROR] 未找到数据库文件: ${DB_FILE}" >&2
  exit 1
fi

mkdir -p "${BACKUP_DIR}"

# 使用 Python 内置 sqlite3.backup() API 执行在线热备并校验完整性，无需宿主机额外安装 sqlite3 CLI
python3 - "${DB_FILE}" "${OUT_FILE}" <<'PY'
import sqlite3
import sys

src_path, dst_path = sys.argv[1], sys.argv[2]
with sqlite3.connect(src_path) as src, sqlite3.connect(dst_path) as dst:
    src.backup(dst)

with sqlite3.connect(dst_path) as chk:
    res = chk.execute("PRAGMA integrity_check").fetchone()
    if not res or res[0] != "ok":
        raise RuntimeError(f"SQLite 完整性校验失败: {res}")
PY

chmod 600 "${OUT_FILE}"
find "${BACKUP_DIR}" -maxdepth 1 -type f -name "opspilot_*.db" -mtime "+${KEEP_DAYS}" -delete

SIZE="$(du -h "${OUT_FILE}" | cut -f1)"
echo "[OK] $(date '+%F %T') 已热备至 ${OUT_FILE} (${SIZE})，清理超 ${KEEP_DAYS} 天旧备份完成"
