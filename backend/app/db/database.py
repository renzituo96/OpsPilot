import json
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any


class Database:
    """企业级 SQLite 存储（WAL + busy_timeout + 索引覆盖），持久化事件、指纹、执行审计、静默窗口与审计日志。"""

    _INCIDENT_JSON_COLS = {
        "alert_names": "alert_names_json",
        "fingerprints": "fingerprints_json",
        "resolved_fingerprints": "resolved_fingerprints_json",
        "diagnosis": "diagnosis_json",
    }
    _INCIDENT_PLAIN_COLS = {
        "service",
        "container",
        "title",
        "severity",
        "category",
        "status",
        "owner",
        "tier",
        "image",
        "alert_level",
        "raw_alert_count",
        "created_at",
        "updated_at",
        "last_alert_at",
        "diagnosed_at",
        "escalated_at",
        "resolved_at",
        "mttr_seconds",
        "resolution_source",
    }

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    @contextmanager
    def _session(self, write: bool = False):
        with self._lock:
            conn = self._connect()
            try:
                yield conn
                if write:
                    conn.commit()
            except Exception:
                if write:
                    conn.rollback()
                raise
            finally:
                conn.close()

    def _init_schema(self) -> None:
        with self._session(write=True) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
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
                    owner TEXT NOT NULL DEFAULT '',
                    tier TEXT NOT NULL DEFAULT '',
                    image TEXT NOT NULL DEFAULT '',
                    alert_level TEXT NOT NULL DEFAULT '',
                    raw_alert_count INTEGER NOT NULL DEFAULT 1,
                    alert_names_json TEXT NOT NULL DEFAULT '[]',
                    fingerprints_json TEXT NOT NULL DEFAULT '[]',
                    resolved_fingerprints_json TEXT NOT NULL DEFAULT '[]',
                    diagnosis_json TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    last_alert_at REAL NOT NULL DEFAULT 0,
                    diagnosed_at REAL,
                    escalated_at REAL,
                    resolved_at REAL,
                    mttr_seconds REAL,
                    resolution_source TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS incident_fingerprints (
                    fingerprint TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS raw_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL DEFAULT '',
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

                CREATE TABLE IF NOT EXISTS remediations (
                    id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL DEFAULT '',
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    decision TEXT NOT NULL DEFAULT 'auto',
                    status TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    operator TEXT NOT NULL DEFAULT 'ai-auto',
                    execution_output TEXT,
                    post_check_status TEXT,
                    post_check_detail TEXT,
                    created_at REAL NOT NULL,
                    executed_at REAL,
                    finished_at REAL
                );

                CREATE TABLE IF NOT EXISTS silences (
                    id TEXT PRIMARY KEY,
                    service TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    starts_at REAL NOT NULL,
                    ends_at REAL NOT NULL,
                    created_by TEXT NOT NULL DEFAULT 'sre-oncall',
                    created_at REAL NOT NULL,
                    canceled_at REAL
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
                """
            )
            # 先补齐旧表缺失列与遗留数据迁移，再创建依赖新列的索引（保证旧版本 SQLite 平滑升级）
            self._migrate_legacy(conn)
            conn.executescript(
                """
                CREATE INDEX IF NOT EXISTS idx_incidents_service_status
                    ON incidents(service, status, last_alert_at);
                CREATE INDEX IF NOT EXISTS idx_incidents_status_updated
                    ON incidents(status, updated_at);
                CREATE INDEX IF NOT EXISTS idx_incident_fp_active
                    ON incident_fingerprints(fingerprint, active);
                CREATE INDEX IF NOT EXISTS idx_incident_fp_inc
                    ON incident_fingerprints(incident_id, active);
                CREATE INDEX IF NOT EXISTS idx_raw_alerts_incident
                    ON raw_alerts(incident_id, received_at);
                CREATE INDEX IF NOT EXISTS idx_remediations_target_time
                    ON remediations(target, action, executed_at);
                CREATE INDEX IF NOT EXISTS idx_remediations_incident
                    ON remediations(incident_id, created_at);
                CREATE INDEX IF NOT EXISTS idx_silences_active
                    ON silences(canceled_at, starts_at, ends_at);
                """
            )

    def _migrate_legacy(self, conn: sqlite3.Connection) -> None:
        inc_cols = {r[1] for r in conn.execute("PRAGMA table_info(incidents)").fetchall()}
        for col, definition in [
            ("owner", "TEXT NOT NULL DEFAULT ''"),
            ("tier", "TEXT NOT NULL DEFAULT ''"),
            ("image", "TEXT NOT NULL DEFAULT ''"),
            ("alert_level", "TEXT NOT NULL DEFAULT ''"),
            ("last_alert_at", "REAL NOT NULL DEFAULT 0"),
            ("diagnosed_at", "REAL"),
            ("escalated_at", "REAL"),
            ("resolution_source", "TEXT NOT NULL DEFAULT ''"),
        ]:
            if col not in inc_cols:
                conn.execute(f"ALTER TABLE incidents ADD COLUMN {col} {definition}")
        conn.execute(
            "UPDATE incidents SET last_alert_at = updated_at WHERE last_alert_at = 0"
        )

        # 迁移并废弃旧版审批工单表 remediation_proposals
        has_old_prop = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='remediation_proposals'"
        ).fetchone()
        if has_old_prop:
            old_rows = conn.execute("SELECT * FROM remediation_proposals").fetchall()
            for r in old_rows:
                old_status = str(r["status"])
                new_status = old_status if old_status in ("succeeded", "failed") else "closed_legacy"
                operator = r["approved_by"] or "legacy"
                decision = "auto" if operator in ("ai-auto-safe", "auto-l1-policy") else "manual"
                executed_at = r["executed_at"] if old_status in ("succeeded", "failed") else None
                conn.execute(
                    """
                    INSERT OR IGNORE INTO remediations (
                        id, incident_id, action, target, decision, status, reason, operator,
                        execution_output, post_check_status, post_check_detail,
                        created_at, executed_at, finished_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        r["id"],
                        r["incident_id"] or "",
                        r["action"],
                        r["target"],
                        decision,
                        new_status,
                        r["reason"] or "",
                        operator,
                        r["execution_output"],
                        r["post_check_status"],
                        r["post_check_detail"],
                        r["created_at"],
                        executed_at,
                        executed_at,
                    ),
                )
            conn.execute("DROP TABLE remediation_proposals")
            conn.execute(
                """
                UPDATE incidents
                SET status = 'open'
                WHERE status IN ('awaiting_approval', 'diagnosing', 'remediating')
                """
            )

        # 回填指纹索引表（兼容历史数据库）
        rows = conn.execute("SELECT id, fingerprints_json, status, updated_at FROM incidents").fetchall()
        for r in rows:
            try:
                fps = json.loads(r["fingerprints_json"] or "[]")
            except Exception:
                fps = []
            active = 0 if r["status"] == "resolved" else 1
            for fp in fps:
                conn.execute(
                    "INSERT OR REPLACE INTO incident_fingerprints (fingerprint, incident_id, active, updated_at) VALUES (?, ?, ?, ?)",
                    (fp, r["id"], active, r["updated_at"]),
                )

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
        now = float(data.get("updated_at", time.time()))
        with self._session(write=True) as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    id, service, container, title, severity, category, status, owner, tier,
                    image, alert_level, raw_alert_count, alert_names_json, fingerprints_json,
                    resolved_fingerprints_json, diagnosis_json,
                    created_at, updated_at, last_alert_at, diagnosed_at, escalated_at,
                    resolved_at, mttr_seconds, resolution_source
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    data["id"],
                    data["service"],
                    data.get("container", ""),
                    data["title"],
                    data.get("severity", "warning"),
                    data.get("category", "general"),
                    data.get("status", "open"),
                    data.get("owner", ""),
                    data.get("tier", ""),
                    data.get("image", ""),
                    data.get("alert_level", ""),
                    data.get("raw_alert_count", 1),
                    json.dumps(data.get("alert_names", []), ensure_ascii=False),
                    json.dumps(data.get("fingerprints", []), ensure_ascii=False),
                    json.dumps(data.get("resolved_fingerprints", []), ensure_ascii=False),
                    json.dumps(data["diagnosis"], ensure_ascii=False) if data.get("diagnosis") else None,
                    data["created_at"],
                    now,
                    data.get("last_alert_at", now),
                    data.get("diagnosed_at"),
                    data.get("escalated_at"),
                    data.get("resolved_at"),
                    data.get("mttr_seconds"),
                    data.get("resolution_source", ""),
                ),
            )
            for fp in data.get("fingerprints", []):
                conn.execute(
                    "INSERT OR REPLACE INTO incident_fingerprints (fingerprint, incident_id, active, updated_at) VALUES (?, ?, 1, ?)",
                    (fp, data["id"], now),
                )
        return self.get_incident(data["id"])  # type: ignore[return-value]

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        if not incident_id:
            return None
        with self._session() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            return self._row_to_incident(row) if row else None

    def find_active_incident_by_fingerprint(self, fingerprint: str) -> dict[str, Any] | None:
        with self._session() as conn:
            row = conn.execute(
                """
                SELECT i.* FROM incidents i
                INNER JOIN incident_fingerprints f ON f.incident_id = i.id
                WHERE f.fingerprint = ? AND f.active = 1 AND i.status != 'resolved'
                ORDER BY i.updated_at DESC LIMIT 1
                """,
                (fingerprint,),
            ).fetchone()
            return self._row_to_incident(row) if row else None

    def find_active_incident_for_service(
        self, service: str, min_last_alert_at: float, container: str = ""
    ) -> dict[str, Any] | None:
        with self._session() as conn:
            if container:
                row = conn.execute(
                    """
                    SELECT * FROM incidents
                    WHERE service = ? AND container = ? AND status != 'resolved' AND last_alert_at >= ?
                    ORDER BY last_alert_at DESC LIMIT 1
                    """,
                    (service, container, min_last_alert_at),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT * FROM incidents
                    WHERE service = ? AND status != 'resolved' AND last_alert_at >= ?
                    ORDER BY last_alert_at DESC LIMIT 1
                    """,
                    (service, min_last_alert_at),
                ).fetchone()
            return self._row_to_incident(row) if row else None

    def list_unfinished_incidents(self) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                """
                SELECT * FROM incidents
                WHERE status IN ('open', 'diagnosing', 'remediating')
                ORDER BY created_at ASC
                """
            ).fetchall()
            return [self._row_to_incident(r) for r in rows]

    def list_escalated_incidents(self) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents WHERE status = 'escalated' ORDER BY escalated_at ASC"
            ).fetchall()
            return [self._row_to_incident(r) for r in rows]

    def update_incident(self, incident_id: str, **fields: Any) -> dict[str, Any] | None:
        if not incident_id:
            return None
        unknown = set(fields) - self._INCIDENT_PLAIN_COLS - set(self._INCIDENT_JSON_COLS)
        if unknown:
            raise ValueError(f"未知 incident 字段: {sorted(unknown)}")
        if not fields:
            return self.get_incident(incident_id)
        columns: list[str] = []
        values: list[Any] = []
        for key, value in fields.items():
            if key in self._INCIDENT_JSON_COLS:
                columns.append(f"{self._INCIDENT_JSON_COLS[key]} = ?")
                values.append(json.dumps(value, ensure_ascii=False) if value is not None else None)
            else:
                columns.append(f"{key} = ?")
                values.append(value)

        now = time.time()
        if "updated_at" not in fields:
            columns.append("updated_at = ?")
            values.append(now)
        values.append(incident_id)

        with self._session(write=True) as conn:
            conn.execute(
                f"UPDATE incidents SET {', '.join(columns)} WHERE id = ?", tuple(values)
            )
            if "fingerprints" in fields:
                for fp in fields["fingerprints"] or []:
                    conn.execute(
                        "INSERT OR REPLACE INTO incident_fingerprints (fingerprint, incident_id, active, updated_at) VALUES (?, ?, 1, ?)",
                        (fp, incident_id, now),
                    )
            if fields.get("status") == "resolved":
                conn.execute(
                    "UPDATE incident_fingerprints SET active = 0, updated_at = ? WHERE incident_id = ?",
                    (now, incident_id),
                )
        return self.get_incident(incident_id)

    def resolve_incident(
        self,
        incident_id: str,
        *,
        operator: str,
        comment: str,
        source: str = "manual",
    ) -> tuple[dict[str, Any] | None, float, bool]:
        """原子幂等结单，返回 (incident, mttr, just_closed)；已结单事件重复调用 just_closed=False 且不重复写审计。"""
        with self._lock:
            inc = self.get_incident(incident_id)
            if not inc:
                return None, 0.0, False
            now = time.time()
            if inc["status"] == "resolved":
                return inc, float(inc.get("mttr_seconds") or max(1.0, now - inc["created_at"])), False
            mttr = round(max(1.0, now - inc["created_at"]), 1)
            updated = self.update_incident(
                incident_id,
                status="resolved",
                resolved_at=now,
                mttr_seconds=mttr,
                resolution_source=source,
                updated_at=now,
            )
            self.add_audit_log(
                actor=operator,
                event_type="incident_resolved",
                incident_id=incident_id,
                detail=f"事件闭环（{source}）{incident_id}，实测 MTTR = {mttr}s。说明：{comment}",
            )
            return updated, mttr, True

    def list_incidents(
        self, limit: int = 50, status: str | None = None, active_only: bool = False
    ) -> list[dict[str, Any]]:
        with self._session() as conn:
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
                    "SELECT * FROM incidents ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall()
            return [self._row_to_incident(r) for r in rows]

    # --- Raw Alerts ---

    def insert_raw_alert(self, alert_data: dict[str, Any]) -> int:
        with self._session(write=True) as conn:
            cur = conn.execute(
                """
                INSERT INTO raw_alerts (
                    incident_id, fingerprint, alertname, service, severity,
                    status, summary, description, labels_json, dedup_action, received_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_data.get("incident_id") or "",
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

    def list_raw_alerts(
        self, incident_id: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        with self._session() as conn:
            if incident_id:
                rows = conn.execute(
                    "SELECT * FROM raw_alerts WHERE incident_id = ? ORDER BY received_at DESC LIMIT ?",
                    (incident_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM raw_alerts ORDER BY received_at DESC LIMIT ?", (limit,)
                ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                d["labels"] = json.loads(d.pop("labels_json") or "{}")
                result.append(d)
            return result

    # --- Auto Remediation Executions (纯执行审计，无审批单状态机) ---

    def create_remediation(self, data: dict[str, Any]) -> dict[str, Any]:
        now = float(data.get("created_at", time.time()))
        rem_id = data.get("id") or f"REM-{time.strftime('%m%d%H%M')}-{uuid.uuid4().hex[:4].upper()}"
        with self._session(write=True) as conn:
            conn.execute(
                """
                INSERT INTO remediations (
                    id, incident_id, action, target, decision, status, reason, operator,
                    execution_output, post_check_status, post_check_detail,
                    created_at, executed_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rem_id,
                    data.get("incident_id") or "",
                    data["action"],
                    data["target"],
                    data.get("decision", "auto"),
                    data.get("status", "executing"),
                    data.get("reason", ""),
                    data.get("operator", "ai-auto"),
                    data.get("execution_output"),
                    data.get("post_check_status"),
                    data.get("post_check_detail"),
                    now,
                    data.get("executed_at"),
                    data.get("finished_at"),
                ),
            )
        return self.get_remediation(rem_id)  # type: ignore[return-value]

    def get_remediation(self, rem_id: str) -> dict[str, Any] | None:
        with self._session() as conn:
            row = conn.execute(
                "SELECT * FROM remediations WHERE id = ?", (rem_id,)
            ).fetchone()
            return dict(row) if row else None

    def update_remediation(self, rem_id: str, **fields: Any) -> dict[str, Any] | None:
        allowed = {
            "incident_id",
            "action",
            "target",
            "decision",
            "status",
            "reason",
            "operator",
            "execution_output",
            "post_check_status",
            "post_check_detail",
            "executed_at",
            "finished_at",
        }
        bad = set(fields) - allowed
        if bad:
            raise ValueError(f"未知 remediation 字段: {sorted(bad)}")
        if not fields:
            return self.get_remediation(rem_id)
        cols = [f"{k} = ?" for k in fields]
        vals = list(fields.values()) + [rem_id]
        with self._session(write=True) as conn:
            conn.execute(
                f"UPDATE remediations SET {', '.join(cols)} WHERE id = ?", tuple(vals)
            )
        return self.get_remediation(rem_id)

    def list_remediations(
        self, incident_id: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        with self._session() as conn:
            if incident_id is not None:
                rows = conn.execute(
                    "SELECT * FROM remediations WHERE incident_id = ? ORDER BY created_at DESC LIMIT ?",
                    (incident_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM remediations ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall()
            return [dict(r) for r in rows]

    def list_remediations_batch(self, incident_ids: list[str], per_incident_limit: int = 3) -> dict[str, list[dict[str, Any]]]:
        """批量获取多个事件的最近 N 条处置记录（消除列表接口 N+1 查询与每行新建 SQLite 连接开销）。"""
        out: dict[str, list[dict[str, Any]]] = {iid: [] for iid in incident_ids}
        ids = [str(x) for x in dict.fromkeys(incident_ids) if x]
        if not ids:
            return out
        placeholders = ",".join("?" for _ in ids)
        with self._session() as conn:
            rows = conn.execute(
                f"SELECT * FROM remediations WHERE incident_id IN ({placeholders}) ORDER BY created_at DESC",
                tuple(ids),
            ).fetchall()
        for r in rows:
            d = dict(r)
            bucket = out.setdefault(str(d.get("incident_id") or ""), [])
            if len(bucket) < per_incident_limit:
                bucket.append(d)
        return out

    def list_interrupted_remediations(self) -> list[dict[str, Any]]:
        """服务重启时仍处于 executing 状态的自愈记录（需立即复检确认真实结果）。"""
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM remediations WHERE status = 'executing' ORDER BY created_at ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def get_recent_executions(
        self, target: str, action: str, since_ts: float
    ) -> list[dict[str, Any]]:
        with self._session() as conn:
            rows = conn.execute(
                """
                SELECT * FROM remediations
                WHERE target = ? AND action = ?
                  AND status IN ('executing', 'succeeded', 'failed')
                  AND executed_at IS NOT NULL AND executed_at >= ?
                ORDER BY executed_at DESC
                """,
                (target, action, since_ts),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Silences (发布维护窗口静默) ---

    def create_silence(
        self,
        *,
        service: str,
        starts_at: float,
        ends_at: float,
        reason: str = "",
        created_by: str = "sre-oncall",
    ) -> dict[str, Any]:
        now = time.time()
        sid = f"SIL-{time.strftime('%m%d%H%M')}-{uuid.uuid4().hex[:4].upper()}"
        with self._session(write=True) as conn:
            conn.execute(
                """
                INSERT INTO silences (id, service, reason, starts_at, ends_at, created_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (sid, service or "*", reason, starts_at, ends_at, created_by, now),
            )
        self.add_audit_log(
            actor=created_by,
            event_type="silence_created",
            detail=f"创建维护静默 {sid}（目标={service or '*'}，持续 {round((ends_at - starts_at) / 60, 1)} 分钟）：{reason}",
        )
        return self.get_silence(sid)  # type: ignore[return-value]

    def get_silence(self, silence_id: str) -> dict[str, Any] | None:
        with self._session() as conn:
            row = conn.execute(
                "SELECT * FROM silences WHERE id = ?", (silence_id,)
            ).fetchone()
            return self._row_to_silence(row) if row else None

    @staticmethod
    def _row_to_silence(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        now = time.time()
        d["is_active"] = bool(
            d["canceled_at"] is None and d["starts_at"] <= now < d["ends_at"]
        )
        return d

    def list_silences(self, active_only: bool = False, limit: int = 100) -> list[dict[str, Any]]:
        now = time.time()
        with self._session() as conn:
            if active_only:
                rows = conn.execute(
                    """
                    SELECT * FROM silences
                    WHERE canceled_at IS NULL AND starts_at <= ? AND ends_at > ?
                    ORDER BY ends_at DESC LIMIT ?
                    """,
                    (now, now, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM silences ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall()
            return [self._row_to_silence(r) for r in rows]

    def is_silenced(self, service: str, container: str = "") -> dict[str, Any] | None:
        now = time.time()
        targets = ("*", service, container or service)
        with self._session() as conn:
            row = conn.execute(
                """
                SELECT * FROM silences
                WHERE canceled_at IS NULL AND starts_at <= ? AND ends_at > ?
                  AND service IN (?, ?, ?)
                ORDER BY CASE WHEN service = '*' THEN 1 ELSE 0 END, ends_at DESC
                LIMIT 1
                """,
                (now, now, *targets),
            ).fetchone()
            return self._row_to_silence(row) if row else None

    def cancel_silence(self, silence_id: str) -> dict[str, Any] | None:
        now = time.time()
        with self._session(write=True) as conn:
            conn.execute(
                "UPDATE silences SET canceled_at = ? WHERE id = ? AND canceled_at IS NULL",
                (now, silence_id),
            )
        return self.get_silence(silence_id)

    # --- Audit Logs & State ---

    def add_audit_log(
        self, actor: str, event_type: str, detail: str, incident_id: str | None = None
    ) -> None:
        with self._session(write=True) as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (incident_id, actor, event_type, detail, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (incident_id or None, actor, event_type, detail, time.time()),
            )

    def list_audit_logs(
        self, incident_id: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        with self._session() as conn:
            if incident_id:
                rows = conn.execute(
                    "SELECT * FROM audit_logs WHERE incident_id = ? ORDER BY created_at DESC LIMIT ?",
                    (incident_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall()
            return [dict(r) for r in rows]

    def prune_history(self, older_than_days: int = 30) -> dict[str, int]:
        now = time.time()
        cutoff = (now + 1.0) if older_than_days <= 0 else (now - older_than_days * 86400.0)
        deleted_incidents = deleted_alerts = deleted_rems = deleted_audits = 0

        with self._session(write=True) as conn:
            rows = conn.execute(
                """
                SELECT id FROM incidents
                WHERE status = 'resolved' AND COALESCE(resolved_at, updated_at, created_at) <= ?
                """,
                (cutoff,),
            ).fetchall()
            inc_ids = [r[0] for r in rows]
            if inc_ids:
                ph = ",".join("?" for _ in inc_ids)
                deleted_alerts = conn.execute(
                    f"DELETE FROM raw_alerts WHERE incident_id IN ({ph})", tuple(inc_ids)
                ).rowcount
                deleted_rems = conn.execute(
                    f"DELETE FROM remediations WHERE incident_id IN ({ph})", tuple(inc_ids)
                ).rowcount
                deleted_audits = conn.execute(
                    f"DELETE FROM audit_logs WHERE incident_id IN ({ph})", tuple(inc_ids)
                ).rowcount
                conn.execute(
                    f"DELETE FROM incident_fingerprints WHERE incident_id IN ({ph})", tuple(inc_ids)
                )
                deleted_incidents = conn.execute(
                    f"DELETE FROM incidents WHERE id IN ({ph})", tuple(inc_ids)
                ).rowcount

            conn.execute(
                "DELETE FROM incident_fingerprints WHERE active = 0"
            )
            deleted_rems += conn.execute(
                "DELETE FROM remediations WHERE incident_id = '' AND COALESCE(finished_at, created_at) <= ?",
                (cutoff,),
            ).rowcount
            deleted_audits += conn.execute(
                "DELETE FROM audit_logs WHERE incident_id IS NULL AND created_at <= ?",
                (cutoff,),
            ).rowcount
            conn.execute(
                "DELETE FROM silences WHERE ends_at <= ?", (cutoff,)
            )

        if any((deleted_incidents, deleted_alerts, deleted_rems, deleted_audits)):
            with self._lock:
                conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None)
                try:
                    conn.execute("PRAGMA busy_timeout=5000")
                    conn.execute("VACUUM")
                finally:
                    conn.close()

        return {
            "deleted_incidents": deleted_incidents,
            "deleted_raw_alerts": deleted_alerts,
            "deleted_remediations": deleted_rems,
            "deleted_audit_logs": deleted_audits,
        }

    def get_dashboard_stats(self) -> dict[str, Any]:
        with self._session() as conn:
            total_firing = conn.execute(
                "SELECT COUNT(*) FROM raw_alerts WHERE status = 'firing'"
            ).fetchone()[0]
            suppressed_alerts = conn.execute(
                """
                SELECT COUNT(*) FROM raw_alerts
                WHERE dedup_action IN ('deduplicated', 'correlated', 'silenced') AND status = 'firing'
                """
            ).fetchone()[0]
            silenced_alerts = conn.execute(
                "SELECT COUNT(*) FROM raw_alerts WHERE dedup_action = 'silenced' AND status = 'firing'"
            ).fetchone()[0]
            total_incidents = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            active_incidents = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE status != 'resolved'"
            ).fetchone()[0]
            resolved_incidents = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE status = 'resolved'"
            ).fetchone()[0]
            active_escalated = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE status = 'escalated'"
            ).fetchone()[0]
            escalated_total = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE escalated_at IS NOT NULL"
            ).fetchone()[0]
            auto_remediated = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE resolution_source = 'ai-auto'"
            ).fetchone()[0]
            auto_rem_actions = conn.execute(
                "SELECT COUNT(*) FROM remediations WHERE operator = 'ai-auto' AND status = 'succeeded'"
            ).fetchone()[0]
            avg_mttr = conn.execute(
                "SELECT AVG(mttr_seconds) FROM incidents WHERE mttr_seconds IS NOT NULL"
            ).fetchone()[0]
            avg_mttd = conn.execute(
                "SELECT AVG(diagnosed_at - created_at) FROM incidents WHERE diagnosed_at IS NOT NULL"
            ).fetchone()[0]

            group_rows = conn.execute(
                "SELECT status, severity, COUNT(*) AS cnt FROM incidents GROUP BY status, severity"
            ).fetchall()
            status_severity_counts = {
                (str(r["status"]), str(r["severity"])): int(r["cnt"]) for r in group_rows
            }

        noise_reduction_rate = (
            round((suppressed_alerts / total_firing) * 100.0, 1) if total_firing > 0 else 0.0
        )
        auto_denom = auto_remediated + escalated_total
        auto_healing_rate = round((auto_remediated / auto_denom) * 100.0, 1) if auto_denom > 0 else 0.0

        return {
            "total_firing_alerts": total_firing,
            "total_incidents": total_incidents,
            "suppressed_alerts": suppressed_alerts,
            "silenced_alerts": silenced_alerts,
            "noise_reduction_rate": noise_reduction_rate,
            "active_incidents": active_incidents,
            "resolved_incidents": resolved_incidents,
            "active_escalated_incidents": active_escalated,
            "escalated_total": escalated_total,
            "auto_remediated_count": auto_remediated,
            "auto_remediation_actions_succeeded": auto_rem_actions,
            "auto_healing_rate": auto_healing_rate,
            "avg_mttr_seconds": round(avg_mttr, 1) if avg_mttr is not None else None,
            "avg_mttd_seconds": round(avg_mttd, 1) if avg_mttd is not None else None,
            "status_severity_counts": status_severity_counts,
        }

    def get_state(self, key: str) -> str | None:
        with self._session() as conn:
            row = conn.execute("SELECT value FROM app_state WHERE key = ?", (key,)).fetchone()
        return str(row[0]) if row else None

    def set_state(self, key: str, value: str) -> None:
        with self._session(write=True) as conn:
            conn.execute(
                """
                INSERT INTO app_state (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (key, value, time.time()),
            )
