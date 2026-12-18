import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any


class Database:
    """线程安全的轻量 SQLite 存储，负责持久化事件、告警、自愈审批与审计日志。"""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    service TEXT NOT NULL,
                    container TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'warning',
                    category TEXT NOT NULL DEFAULT 'general',
                    status TEXT NOT NULL DEFAULT 'open',
                    raw_alert_count INTEGER NOT NULL DEFAULT 1,
                    alert_names_json TEXT NOT NULL DEFAULT '[]',
                    fingerprints_json TEXT NOT NULL DEFAULT '[]',
                    resolved_fingerprints_json TEXT NOT NULL DEFAULT '[]',
                    diagnosis_json TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    resolved_at REAL,
                    mttr_seconds REAL
                );

                CREATE TABLE IF NOT EXISTS raw_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    alertname TEXT NOT NULL,
                    service TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    summary TEXT NOT NULL DEFAULT '',
                    description TEXT NOT NULL DEFAULT '',
                    labels_json TEXT NOT NULL DEFAULT '{}',
                    dedup_action TEXT NOT NULL,
                    received_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS remediation_proposals (
                    id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    command_preview TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending_approval',
                    approved_by TEXT,
                    execution_output TEXT,
                    post_check_status TEXT,
                    post_check_detail TEXT,
                    baseline_disk_mb REAL,
                    created_at REAL NOT NULL,
                    executed_at REAL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT,
                    actor TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS app_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_incidents_service_status
                    ON incidents(service, status, updated_at);
                CREATE INDEX IF NOT EXISTS idx_raw_alerts_incident
                    ON raw_alerts(incident_id, received_at);
                CREATE INDEX IF NOT EXISTS idx_remediation_incident
                    ON remediation_proposals(incident_id, created_at);
                CREATE INDEX IF NOT EXISTS idx_remediation_target_time
                    ON remediation_proposals(target, action, executed_at);
                """
            )
            # 兼容存量 SQLite 数据库的平滑列迁移
            cols = {
                r[1]
                for r in conn.execute("PRAGMA table_info(remediation_proposals)").fetchall()
            }
            if "baseline_disk_mb" not in cols:
                conn.execute("ALTER TABLE remediation_proposals ADD COLUMN baseline_disk_mb REAL")

    @staticmethod
    def _row_to_incident(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["alert_names"] = json.loads(item.pop("alert_names_json") or "[]")
        item["fingerprints"] = json.loads(item.pop("fingerprints_json") or "[]")
        item["resolved_fingerprints"] = json.loads(item.pop("resolved_fingerprints_json") or "[]")
        diag_raw = item.pop("diagnosis_json", None)
        item["diagnosis"] = json.loads(diag_raw) if diag_raw else None
        return item

    # --- Incident CRUD ---

    def create_incident(self, data: dict[str, Any]) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    id, service, container, title, severity, category, status,
                    raw_alert_count, alert_names_json, fingerprints_json,
                    resolved_fingerprints_json, diagnosis_json,
                    created_at, updated_at, resolved_at, mttr_seconds
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    data["id"],
                    data["service"],
                    data.get("container", ""),
                    data["title"],
                    data.get("severity", "warning"),
                    data.get("category", "general"),
                    data.get("status", "open"),
                    data.get("raw_alert_count", 1),
                    json.dumps(data.get("alert_names", []), ensure_ascii=False),
                    json.dumps(data.get("fingerprints", []), ensure_ascii=False),
                    json.dumps(data.get("resolved_fingerprints", []), ensure_ascii=False),
                    json.dumps(data["diagnosis"], ensure_ascii=False)
                    if data.get("diagnosis")
                    else None,
                    data["created_at"],
                    data["updated_at"],
                    data.get("resolved_at"),
                    data.get("mttr_seconds"),
                ),
            )
        return self.get_incident(data["id"])  # type: ignore[return-value]

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
            return self._row_to_incident(row) if row else None

    def find_active_incident_for_service(
        self, service: str, min_updated_at: float
    ) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM incidents
                WHERE service = ? AND status != 'resolved' AND updated_at >= ?
                ORDER BY updated_at DESC LIMIT 1
                """,
                (service, min_updated_at),
            ).fetchone()
            return self._row_to_incident(row) if row else None

    def find_active_incident_by_fingerprint(self, fingerprint: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM incidents
                WHERE status != 'resolved'
                ORDER BY updated_at DESC
                """
            ).fetchall()
            for row in rows:
                inc = self._row_to_incident(row)
                if fingerprint in inc["fingerprints"]:
                    return inc
            return None

    def update_incident(self, incident_id: str, **fields: Any) -> dict[str, Any] | None:
        if not fields:
            return self.get_incident(incident_id)
        columns: list[str] = []
        values: list[Any] = []
        json_map = {
            "alert_names": "alert_names_json",
            "fingerprints": "fingerprints_json",
            "resolved_fingerprints": "resolved_fingerprints_json",
            "diagnosis": "diagnosis_json",
        }
        for key, value in fields.items():
            if key in json_map:
                columns.append(f"{json_map[key]} = ?")
                values.append(json.dumps(value, ensure_ascii=False) if value is not None else None)
            else:
                columns.append(f"{key} = ?")
                values.append(value)

        if "updated_at" not in fields:
            columns.append("updated_at = ?")
            values.append(time.time())

        values.append(incident_id)
        with self._lock, self._connect() as conn:
            conn.execute(
                f"UPDATE incidents SET {', '.join(columns)} WHERE id = ?",
                tuple(values),
            )
        return self.get_incident(incident_id)

    def resolve_incident(
        self,
        incident_id: str,
        *,
        operator: str,
        comment: str,
        detail_prefix: str = "人工关闭事件",
    ) -> tuple[dict[str, Any] | None, float]:
        """统一关闭故障事件、计算实测 MTTR 并写入审计日志（供 REST API 与 ChatOps 共用）。"""
        inc = self.get_incident(incident_id)
        if not inc:
            return None, 0.0
        now = time.time()
        mttr = round(max(1.0, now - inc["created_at"]), 1)
        updated = self.update_incident(
            incident_id,
            status="resolved",
            resolved_at=now,
            mttr_seconds=mttr,
            updated_at=now,
        )
        self.add_audit_log(
            actor=operator,
            event_type="incident_resolved",
            incident_id=incident_id,
            detail=f"{detail_prefix} {incident_id}，MTTR = {mttr}s。备注：{comment}",
        )
        return updated, mttr

    def list_incidents(
        self,
        limit: int = 50,
        status: str | None = None,
        active_only: bool = False,
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if active_only:
                rows = conn.execute(
                    "SELECT * FROM incidents WHERE status != 'resolved' ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            elif status:
                rows = conn.execute(
                    "SELECT * FROM incidents WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM incidents ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [self._row_to_incident(r) for r in rows]

    # --- Raw Alerts ---

    def insert_raw_alert(self, alert_data: dict[str, Any]) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO raw_alerts (
                    incident_id, fingerprint, alertname, service, severity,
                    status, summary, description, labels_json, dedup_action, received_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_data["incident_id"],
                    alert_data["fingerprint"],
                    alert_data["alertname"],
                    alert_data["service"],
                    alert_data["severity"],
                    alert_data["status"],
                    alert_data.get("summary", ""),
                    alert_data.get("description", ""),
                    json.dumps(alert_data.get("labels", {}), ensure_ascii=False),
                    alert_data["dedup_action"],
                    alert_data["received_at"],
                ),
            )
            return int(cur.lastrowid)

    def list_raw_alerts(self, incident_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if incident_id:
                rows = conn.execute(
                    "SELECT * FROM raw_alerts WHERE incident_id = ? ORDER BY received_at DESC LIMIT ?",
                    (incident_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM raw_alerts ORDER BY received_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                d["labels"] = json.loads(d.pop("labels_json") or "{}")
                result.append(d)
            return result

    # --- Remediation Proposals ---

    def create_remediation(self, data: dict[str, Any]) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO remediation_proposals (
                    id, incident_id, action, target, risk_level, reason,
                    command_preview, status, approved_by, execution_output,
                    post_check_status, post_check_detail, baseline_disk_mb,
                    created_at, executed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    data["id"],
                    data["incident_id"],
                    data["action"],
                    data["target"],
                    data["risk_level"],
                    data["reason"],
                    data["command_preview"],
                    data.get("status", "pending_approval"),
                    data.get("approved_by"),
                    data.get("execution_output"),
                    data.get("post_check_status"),
                    data.get("post_check_detail"),
                    data.get("baseline_disk_mb"),
                    data["created_at"],
                    data.get("executed_at"),
                ),
            )
        return self.get_remediation(data["id"])  # type: ignore[return-value]

    def get_remediation(self, rem_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM remediation_proposals WHERE id = ?", (rem_id,)
            ).fetchone()
            return dict(row) if row else None

    def update_remediation(self, rem_id: str, **fields: Any) -> dict[str, Any] | None:
        if not fields:
            return self.get_remediation(rem_id)
        columns = [f"{k} = ?" for k in fields]
        values = list(fields.values()) + [rem_id]
        with self._lock, self._connect() as conn:
            conn.execute(
                f"UPDATE remediation_proposals SET {', '.join(columns)} WHERE id = ?",
                tuple(values),
            )
        return self.get_remediation(rem_id)

    def list_remediations(
        self, incident_id: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if incident_id:
                rows = conn.execute(
                    "SELECT * FROM remediation_proposals WHERE incident_id = ? ORDER BY created_at DESC LIMIT ?",
                    (incident_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM remediation_proposals ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def list_pending_remediations(self) -> list[dict[str, Any]]:
        """列出所有所属事件尚未闭环且处于待处理/护栏拦截状态的修复提案，供自动巡检器核销。"""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT r.*
                FROM remediation_proposals r
                JOIN incidents i ON i.id = r.incident_id
                WHERE r.status IN ('pending_approval', 'blocked_guardrail')
                  AND i.status != 'resolved'
                ORDER BY r.created_at DESC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def get_recent_executions(
        self, target: str, action: str, since_ts: float
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM remediation_proposals
                WHERE target = ? AND action = ?
                  AND status IN ('succeeded', 'executed_auto', 'failed')
                  AND executed_at IS NOT NULL AND executed_at >= ?
                ORDER BY executed_at DESC
                """,
                (target, action, since_ts),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Audit Logs ---

    def add_audit_log(
        self, actor: str, event_type: str, detail: str, incident_id: str | None = None
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (incident_id, actor, event_type, detail, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (incident_id, actor, event_type, detail, time.time()),
            )

    def list_audit_logs(
        self, incident_id: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if incident_id:
                rows = conn.execute(
                    "SELECT * FROM audit_logs WHERE incident_id = ? ORDER BY created_at DESC LIMIT ?",
                    (incident_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def prune_history(self, older_than_days: int = 30) -> dict[str, int]:
        """
        数据生命周期清理（Retention TTL）：
        仅清理超过保留期的【已闭环】历史事件及其关联告警/提案/审计日志，绝不删除任何活跃故障。
        older_than_days = 0 表示清理全部已闭环历史记录（常用于演练后一键清爽）。
        """
        now = time.time()
        cutoff = (now + 1.0) if older_than_days <= 0 else (now - older_than_days * 86400.0)

        deleted_incidents = 0
        deleted_alerts = 0
        deleted_rems = 0
        deleted_audits = 0

        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT id FROM incidents
                    WHERE status = 'resolved'
                      AND COALESCE(resolved_at, updated_at, created_at) <= ?
                    """,
                    (cutoff,),
                ).fetchall()
                inc_ids = [r[0] for r in rows]

                if inc_ids:
                    placeholders = ",".join("?" for _ in inc_ids)
                    deleted_alerts = conn.execute(
                        f"DELETE FROM raw_alerts WHERE incident_id IN ({placeholders})",
                        tuple(inc_ids),
                    ).rowcount
                    deleted_rems = conn.execute(
                        f"DELETE FROM remediation_proposals WHERE incident_id IN ({placeholders})",
                        tuple(inc_ids),
                    ).rowcount
                    deleted_audits += conn.execute(
                        f"DELETE FROM audit_logs WHERE incident_id IN ({placeholders})",
                        tuple(inc_ids),
                    ).rowcount
                    deleted_incidents = conn.execute(
                        f"DELETE FROM incidents WHERE id IN ({placeholders})",
                        tuple(inc_ids),
                    ).rowcount

                # 清理无关联事件的过期系统级审计日志（如历史重载、旧清理记录）
                deleted_audits += conn.execute(
                    "DELETE FROM audit_logs WHERE incident_id IS NULL AND created_at <= ?",
                    (cutoff,),
                ).rowcount

            # 若确实删除了数据，执行 VACUUM 真正回收磁盘空间
            if any((deleted_incidents, deleted_alerts, deleted_rems, deleted_audits)):
                vconn = sqlite3.connect(str(self.db_path), isolation_level=None)
                try:
                    vconn.execute("VACUUM")
                finally:
                    vconn.close()

        return {
            "deleted_incidents": deleted_incidents,
            "deleted_raw_alerts": deleted_alerts,
            "deleted_remediations": deleted_rems,
            "deleted_audit_logs": deleted_audits,
        }

    # --- Dashboard KPI 聚合统计 ---

    def get_dashboard_stats(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            total_firing = conn.execute(
                "SELECT COUNT(*) FROM raw_alerts WHERE status = 'firing'"
            ).fetchone()[0]
            total_incidents = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            active_incidents = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE status != 'resolved'"
            ).fetchone()[0]
            resolved_incidents = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE status = 'resolved'"
            ).fetchone()[0]
            pending_approvals = conn.execute(
                """
                SELECT COUNT(*)
                FROM remediation_proposals r
                JOIN incidents i ON i.id = r.incident_id
                WHERE r.status = 'pending_approval' AND i.status != 'resolved'
                """
            ).fetchone()[0]
            auto_remediated = conn.execute(
                "SELECT COUNT(*) FROM remediation_proposals WHERE approved_by = 'auto-l1-policy' AND status = 'succeeded'"
            ).fetchone()[0]
            manual_remediated = conn.execute(
                "SELECT COUNT(*) FROM remediation_proposals WHERE approved_by != 'auto-l1-policy' AND status = 'succeeded'"
            ).fetchone()[0]
            avg_mttr = conn.execute(
                "SELECT AVG(mttr_seconds) FROM incidents WHERE mttr_seconds IS NOT NULL"
            ).fetchone()[0]

            diag_rows = conn.execute(
                "SELECT diagnosis_json FROM incidents WHERE diagnosis_json IS NOT NULL"
            ).fetchall()
            diag_durations = []
            for r in diag_rows:
                try:
                    d = json.loads(r[0])
                    if isinstance(d.get("diagnosis_duration_ms"), (int, float)):
                        diag_durations.append(d["diagnosis_duration_ms"])
                except Exception:
                    pass

        suppressed_alerts = max(0, total_firing - total_incidents)
        noise_reduction_rate = (
            round((suppressed_alerts / total_firing) * 100.0, 1) if total_firing > 0 else 0.0
        )
        avg_diag_ms = round(sum(diag_durations) / len(diag_durations), 1) if diag_durations else 0.0

        return {
            "total_firing_alerts": total_firing,
            "total_incidents": total_incidents,
            "suppressed_alerts": suppressed_alerts,
            "noise_reduction_rate": noise_reduction_rate,
            "active_incidents": active_incidents,
            "resolved_incidents": resolved_incidents,
            "pending_approvals": pending_approvals,
            "auto_remediated_count": auto_remediated,
            "manual_remediated_count": manual_remediated,
            "avg_mttr_seconds": round(avg_mttr, 1) if avg_mttr is not None else None,
            "avg_diagnosis_ms": avg_diag_ms,
        }

    # --- 持久化轻量运行时状态（如飞书默认推送群 chat_id，不受历史日志清理影响） ---

    def get_state(self, key: str) -> str | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT value FROM app_state WHERE key = ?", (key,)).fetchone()
        return str(row[0]) if row else None

    def set_state(self, key: str, value: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO app_state (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (key, value, time.time()),
            )
