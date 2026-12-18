from pathlib import Path

from fastapi.testclient import TestClient

from app.agent.rag import SOPKnowledgeBase
from app.agent.tools import redact_sensitive
from app.config import Settings
from app.main import create_app


def _make_test_app(tmp_path: Path, auto_l1: bool = False, cooldown: int = 300):
    kb_dir = Path(__file__).resolve().parents[2] / "knowledge_base"
    chaos_dir = tmp_path / "chaos_disk"
    chaos_dir.mkdir(parents=True, exist_ok=True)

    cfg = Settings(
        llm_mode="mock",
        llm_api_key="",
        database_path=tmp_path / "test_opspilot.db",
        knowledge_base_dir=kb_dir,
        chaos_disk_dir=chaos_dir,
        prometheus_url="http://127.0.0.1:19999",
        demo_service_url="http://127.0.0.1:19998",
        auto_remediate_l1=auto_l1,
        l1_auto_actions=["clean_temp_logs"],
        remediation_cooldown_seconds=cooldown,
        remediation_max_per_hour=2,
        post_check_delay_seconds=0,
        managed_containers=["opspilot-demo-service"],
    )
    app = create_app(cfg, enable_reconciler=False)
    return app, chaos_dir


def test_rag_sop_matching_and_reload(tmp_path: Path):
    kb_dir = Path(__file__).resolve().parents[2] / "knowledge_base"
    kb = SOPKnowledgeBase(kb_dir)
    assert len(kb.list_documents()) == 5

    oom_hits = kb.search("DemoServiceHighMemory 容器 OOMKilled 内存泄漏")
    assert oom_hits and oom_hits[0]["filename"] == "02_memory_oom.md"

    disk_hits = kb.search("DemoServiceTempDiskHigh 临时日志目录 磁盘空间")
    assert disk_hits and disk_hits[0]["filename"] == "04_disk_pressure.md"

    err_hits = kb.search("DemoServiceHighErrorRate ConnectionPoolExhaustedError 5xx")
    assert err_hits and err_hits[0]["filename"] == "03_http_5xx_storm.md"

    reload_info = kb.reload()
    assert reload_info["count"] == 5


def test_sensitive_log_redaction():
    raw = "api_key=sk-1234567890abcdef password=mySecret99 token: bearer_xyz123"
    cleaned = redact_sensitive(raw)
    assert "sk-1234567890abcdef" not in cleaned
    assert "mySecret99" not in cleaned
    assert "bearer_xyz123" not in cleaned
    assert cleaned.count("***REDACTED***") == 3


def test_alert_storm_noise_reduction_and_resolution(tmp_path: Path):
    app, _ = _make_test_app(tmp_path)
    client = TestClient(app)

    # 连续推送 5 批 × 4 条关联/重复告警 = 20 条原始告警
    for batch in range(5):
        payload = {
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": name,
                        "severity": sev,
                        "service": "demo-service",
                        "container": "opspilot-demo-service",
                        "category": cat,
                    },
                    "annotations": {"summary": f"批次 {batch} - {name}"},
                    "fingerprint": f"fp-{cat}",
                }
                for name, sev, cat in [
                    ("DemoServiceHighCPU", "warning", "cpu"),
                    ("DemoServiceHighLatency", "warning", "latency"),
                    ("DemoServiceHighErrorRate", "critical", "http_5xx"),
                    ("DemoServiceHighMemory", "critical", "memory"),
                ]
            ],
        }
        r = client.post("/api/v1/alerts/webhook", json=payload)
        assert r.status_code == 200

    stats = client.get("/api/v1/dashboard/stats").json()
    assert stats["total_firing_alerts"] == 20
    assert stats["total_incidents"] == 1
    assert stats["suppressed_alerts"] == 19
    assert stats["noise_reduction_rate"] == 95.0

    # 校验严重度已升级为 critical，且已完成 AI 诊断并留存只读工具链
    incidents = client.get("/api/v1/incidents").json()["items"]
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["severity"] == "critical"
    assert inc["diagnosis"] is not None
    assert len(inc["diagnosis"]["tool_traces"]) >= 2

    # 推送全部 4 个指纹的 resolved 信号，验证事件自动闭环并统计 MTTR
    resolved_payload = {
        "status": "resolved",
        "alerts": [
            {
                "status": "resolved",
                "labels": {"alertname": name, "service": "demo-service", "severity": "warning"},
                "fingerprint": f"fp-{cat}",
            }
            for name, cat in [
                ("DemoServiceHighCPU", "cpu"),
                ("DemoServiceHighLatency", "latency"),
                ("DemoServiceHighErrorRate", "http_5xx"),
                ("DemoServiceHighMemory", "memory"),
            ]
        ],
    }
    r2 = client.post("/api/v1/alerts/webhook", json=resolved_payload)
    assert r2.status_code == 200
    assert inc["id"] in r2.json()["resolved_incidents"]

    detail = client.get(f"/api/v1/incidents/{inc['id']}").json()["incident"]
    assert detail["status"] == "resolved"
    assert detail["mttr_seconds"] >= 1.0


def test_disk_alert_approval_remediation_and_post_check(tmp_path: Path):
    app, chaos_dir = _make_test_app(tmp_path, auto_l1=False)
    client = TestClient(app)

    # 在安全隔离目录写入测试日志文件，并放一个非 .log 文件验证不会被误删
    dummy_log = chaos_dir / "order_debug_dump_test.log"
    dummy_log.write_bytes(b"0" * (1024 * 1024))
    keep_file = chaos_dir / "keep_readme.txt"
    keep_file.write_text("do not delete", encoding="utf-8")

    resp = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "DemoServiceTempDiskHigh",
                        "severity": "warning",
                        "service": "demo-service",
                        "container": "opspilot-demo-service",
                        "category": "disk",
                    },
                    "annotations": {"summary": "业务临时日志目录占用超阈值"},
                    "fingerprint": "fp-disk-1",
                }
            ],
        },
    )
    assert resp.status_code == 200
    inc_id = resp.json()["created_incidents"][0]

    detail = client.get(f"/api/v1/incidents/{inc_id}").json()
    assert detail["incident"]["status"] == "awaiting_approval"
    assert detail["remediations"][0]["action"] == "clean_temp_logs"
    assert detail["remediations"][0]["risk_level"] == "L1"

    rem_id = detail["remediations"][0]["id"]
    # 防呆校验：传入错误动作名必须被拒绝，防止误操作
    bad_resp = client.post(
        f"/api/v1/remediations/{rem_id}/approve",
        json={"operator": "tester", "expected_action": "restart_container"},
    )
    assert bad_resp.status_code == 400
    assert "防呆校验失败" in bad_resp.json()["detail"]

    approve_resp = client.post(
        f"/api/v1/remediations/{rem_id}/approve",
        json={"operator": "tester", "comment": "确认清理隔离日志", "expected_action": "clean_temp_logs"},
    )
    assert approve_resp.status_code == 200
    body = approve_resp.json()
    assert body["remediation"]["status"] == "succeeded"
    assert body["remediation"]["post_check_status"] == "passed"
    assert body["incident"]["status"] == "resolved"
    assert not dummy_log.exists()
    assert keep_file.exists()


def test_l1_auto_remediation_and_guardrail_protection(tmp_path: Path):
    app, chaos_dir = _make_test_app(tmp_path, auto_l1=True, cooldown=300)
    client = TestClient(app)

    # 1) L1 自动自愈：收到磁盘告警后无需人工审批即自动清理并闭环
    (chaos_dir / "auto_clean.log").write_bytes(b"x" * 2048)
    r1 = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "DemoServiceTempDiskHigh",
                        "severity": "warning",
                        "service": "demo-service",
                        "category": "disk",
                    },
                    "fingerprint": "fp-disk-auto-1",
                }
            ],
        },
    )
    inc1_id = r1.json()["created_incidents"][0]
    d1 = client.get(f"/api/v1/incidents/{inc1_id}").json()
    assert d1["incident"]["status"] == "resolved"
    assert d1["remediations"][0]["approved_by"] == "auto-l1-policy"
    assert not (chaos_dir / "auto_clean.log").exists()

    # 2) 冷却期护栏：短时间内第二次触发同目标 clean_temp_logs 必须被护栏拦截
    (chaos_dir / "auto_clean_2.log").write_bytes(b"x" * 2048)
    r2 = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "DemoServiceTempDiskHigh",
                        "severity": "warning",
                        "service": "demo-service",
                        "category": "disk",
                    },
                    "fingerprint": "fp-disk-auto-2",
                }
            ],
        },
    )
    inc2_id = r2.json()["created_incidents"][0]
    d2 = client.get(f"/api/v1/incidents/{inc2_id}").json()
    assert d2["remediations"][0]["status"] == "blocked_guardrail"
    assert "冷却期保护" in d2["remediations"][0]["execution_output"]

    # 3) 容器白名单护栏：严禁重启不在 MANAGED_CONTAINERS 中的容器
    guard_err = app.state.remediator._check_guardrails("restart_container", "opspilot-prometheus")
    assert guard_err is not None
    assert "不在托管白名单" in guard_err


def test_api_root_health_and_grafana_prometheus_metrics(tmp_path: Path):
    app, _ = _make_test_app(tmp_path)
    client = TestClient(app)

    assert client.get("/health").status_code == 200
    root_body = client.get("/").json()
    assert root_body["service"] == "OpsPilot AIOps Backend"

    # 写入 1 条告警后校验 /metrics 暴露面向 Grafana 的实时指标与事件信息表
    client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {"alertname": "DemoServiceHighCPU", "service": "demo-service", "severity": "warning"},
                    "annotations": {"summary": "CPU 过高测试"},
                    "fingerprint": "fp-grafana-test",
                }
            ],
        },
    )
    metrics_resp = client.get("/metrics")
    assert metrics_resp.status_code == 200
    assert "opspilot_noise_reduction_percent" in metrics_resp.text
    assert "opspilot_firing_alerts_count" in metrics_resp.text
    assert "opspilot_recent_incident_info" in metrics_resp.text


def test_auto_verify_reconciler_detects_native_fix_without_false_positive(tmp_path: Path):
    app, chaos_dir = _make_test_app(tmp_path, auto_l1=False)
    client = TestClient(app)

    # 1) 防误判验证：目录原本为空（0MB）时收到磁盘告警，巡检器不得误核销
    r_empty = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {"alertname": "DemoServiceTempDiskHigh", "service": "empty-svc", "category": "disk"},
                    "annotations": {"summary": "压测假告警"},
                    "fingerprint": "fp-empty-disk",
                }
            ],
        },
    )
    inc_empty = r_empty.json()["created_incidents"][0]
    assert app.state.remediator.reconcile_pending_proposals() == []
    assert client.get(f"/api/v1/incidents/{inc_empty}").json()["incident"]["status"] == "awaiting_approval"

    # 2) 真实因果自动核销：写入 12MB 临时日志 -> 触发告警 -> 巡检未清理前不核销 -> 原生删除后自动核销闭环
    big_log = chaos_dir / "native_clean_test.log"
    big_log.write_bytes(b"0" * (12 * 1024 * 1024))
    r_real = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {"alertname": "DemoServiceTempDiskHigh", "service": "demo-service", "category": "disk"},
                    "annotations": {"summary": "真实日志堆积"},
                    "fingerprint": "fp-real-disk",
                }
            ],
        },
    )
    inc_real = r_real.json()["created_incidents"][0]
    rem_real = client.get(f"/api/v1/incidents/{inc_real}").json()["remediations"][0]["id"]

    # 未清理前巡检不会误关闭
    assert app.state.remediator.reconcile_pending_proposals() == []

    # 模拟运维人员在终端亲手执行原生命令 rm -f
    big_log.unlink()
    verified = app.state.remediator.reconcile_pending_proposals()
    assert rem_real in verified

    detail = client.get(f"/api/v1/incidents/{inc_real}").json()
    assert detail["incident"]["status"] == "resolved"
    assert detail["incident"]["mttr_seconds"] >= 1.0
    assert detail["remediations"][0]["status"] == "succeeded"
    assert detail["remediations"][0]["approved_by"] == "auto-verify-reconciler"
    assert detail["remediations"][0]["post_check_status"] == "passed"


def test_active_only_filter_audit_filter_and_safe_prune(tmp_path: Path):
    app, _ = _make_test_app(tmp_path, auto_l1=False)
    client = TestClient(app)

    # 创建 2 个不同服务的事件：1 个保持活跃，1 个手动闭环
    r1 = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {"alertname": "DemoServiceHighCPU", "service": "svc-active", "category": "cpu"},
                    "fingerprint": "fp-active-1",
                }
            ],
        },
    )
    inc_active = r1.json()["created_incidents"][0]

    r2 = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {"alertname": "DemoServiceDown", "service": "svc-closed", "category": "availability"},
                    "fingerprint": "fp-closed-1",
                }
            ],
        },
    )
    inc_closed = r2.json()["created_incidents"][0]
    assert client.post(f"/api/v1/incidents/{inc_closed}/resolve").status_code == 200

    # 验证活跃/历史筛选
    active_items = client.get("/api/v1/incidents?active_only=true").json()["items"]
    assert [x["id"] for x in active_items] == [inc_active]
    resolved_items = client.get("/api/v1/incidents?status=resolved").json()["items"]
    assert [x["id"] for x in resolved_items] == [inc_closed]

    # 验证按事件 ID 精准过滤审计日志
    active_logs = client.get(f"/api/v1/audit-logs?incident_id={inc_active}").json()["items"]
    assert active_logs and all(row["incident_id"] == inc_active for row in active_logs)

    # 验证 prune 0 仅清理已闭环记录，活跃故障必须完好保留
    prune_res = client.post("/api/v1/maintenance/prune?days=0").json()
    assert prune_res["deleted_incidents"] == 1
    assert client.get(f"/api/v1/incidents/{inc_closed}").status_code == 404
    assert client.get(f"/api/v1/incidents/{inc_active}").status_code == 200


def test_custom_container_zero_code_post_check(tmp_path: Path):
    """验证任意零侵入自定义业务容器重启后不依赖 demo-service/health，直接经 Docker API 复检通过。"""
    app, _ = _make_test_app(tmp_path, auto_l1=False)

    class _FakeContainer:
        attrs = {"State": {"Running": True, "OOMKilled": False, "Health": {"Status": "healthy"}}}

        def reload(self):
            return None

    class _FakeContainers:
        def get(self, name):
            assert name == "my-web-app"
            return _FakeContainer()

    class _FakeDocker:
        containers = _FakeContainers()

    app.state.remediator._docker_client = _FakeDocker()
    ok, detail = app.state.remediator._post_check("restart_container", target="my-web-app", skip_delay=True)
    assert ok is True
    assert "my-web-app" in detail
    assert "healthy" in detail


def test_auto_remediate_whitelisted_container_restart_and_block_unmanaged(tmp_path: Path):
    """验证开启 AI 自愈后：白名单无状态容器可自动重启闭环，未托管容器（如数据库）严禁自动重启。"""
    kb_dir = Path(__file__).resolve().parents[2] / "knowledge_base"
    chaos_dir = tmp_path / "chaos_disk"
    chaos_dir.mkdir(parents=True, exist_ok=True)
    cfg = Settings(
        llm_mode="mock",
        llm_api_key="",
        database_path=tmp_path / "test_auto_restart.db",
        knowledge_base_dir=kb_dir,
        chaos_disk_dir=chaos_dir,
        prometheus_url="http://127.0.0.1:19999",
        demo_service_url="http://127.0.0.1:19998",
        auto_remediate_l1=True,
        l1_auto_actions=["clean_temp_logs", "reset_demo_chaos", "restart_container"],
        remediation_cooldown_seconds=300,
        remediation_max_per_hour=3,
        post_check_delay_seconds=0,
        managed_containers=["my-web-app"],
    )
    app = create_app(cfg, enable_reconciler=False)
    restarted_targets: list[str] = []

    class _FakeContainer:
        def __init__(self, name: str):
            self.name = name
            self.status = "exited"
            self.attrs = {"State": {"Running": False, "OOMKilled": False}}

        def reload(self):
            return None

        def start(self):
            restarted_targets.append(self.name)
            self.status = "running"
            self.attrs = {"State": {"Running": True, "OOMKilled": False}}

        def restart(self, timeout=10):
            restarted_targets.append(self.name)
            self.status = "running"
            self.attrs = {"State": {"Running": True, "OOMKilled": False}}

    fake_map = {"my-web-app": _FakeContainer("my-web-app"), "prod-mysql": _FakeContainer("prod-mysql")}

    class _FakeContainers:
        def get(self, name):
            return fake_map[name]

    class _FakeDocker:
        containers = _FakeContainers()

    app.state.remediator._docker_client = _FakeDocker()
    client = TestClient(app)

    # 1) 托管白名单容器 my-web-app 宕机 -> AI 自动重启 + 复检通过 + 自动闭环
    r1 = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "MyWebAppDown",
                        "severity": "critical",
                        "service": "my-web-app",
                        "container": "my-web-app",
                        "category": "availability",
                    },
                    "fingerprint": "fp-managed-down",
                }
            ],
        },
    )
    inc1 = r1.json()["created_incidents"][0]
    d1 = client.get(f"/api/v1/incidents/{inc1}").json()
    assert restarted_targets == ["my-web-app"]
    assert d1["incident"]["status"] == "resolved"
    assert d1["remediations"][0]["status"] == "succeeded"
    assert d1["remediations"][0]["approved_by"] == "auto-l1-policy"

    # 2) 未托管容器 prod-mysql 宕机 -> 严禁自动重启，必须停留在 awaiting_approval 等待人工处置
    r2 = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "MysqlDown",
                        "severity": "critical",
                        "service": "prod-mysql",
                        "container": "prod-mysql",
                        "category": "availability",
                    },
                    "fingerprint": "fp-unmanaged-down",
                }
            ],
        },
    )
    inc2 = r2.json()["created_incidents"][0]
    d2 = client.get(f"/api/v1/incidents/{inc2}").json()
    assert "prod-mysql" not in restarted_targets
    assert d2["incident"]["status"] == "awaiting_approval"
    assert d2["remediations"][0]["status"] == "pending_approval"


def test_chatops_remote_approve_and_prune_via_command(tmp_path: Path):
    """验证通过群聊消息远程指挥 AI 执行安全修复与清理已闭环历史，并校验 Token 权限。"""
    kb_dir = Path(__file__).resolve().parents[2] / "knowledge_base"
    chaos_dir = tmp_path / "chaos_disk"
    chaos_dir.mkdir(parents=True, exist_ok=True)
    cfg = Settings(
        llm_mode="mock",
        llm_api_key="",
        database_path=tmp_path / "test_chatops.db",
        knowledge_base_dir=kb_dir,
        chaos_disk_dir=chaos_dir,
        prometheus_url="http://127.0.0.1:19999",
        demo_service_url="http://127.0.0.1:19998",
        auto_remediate_l1=False,
        chatops_verify_token="secret-token-123",
        post_check_delay_seconds=0,
    )
    app = create_app(cfg, enable_reconciler=False)
    client = TestClient(app)

    # 1) 错误 Token 必须被 403 拦截
    bad = client.post(
        "/api/v1/chatops/command",
        json={"text": "状态"},
        headers={"X-OpsPilot-Token": "wrong-token"},
    )
    assert bad.status_code == 403

    # 2) 制造磁盘告警并由群消息「执行 REM-xxx」远程触发 AI 修复 + 自动复检闭环
    log_file = chaos_dir / "chatops_test.log"
    log_file.write_bytes(b"0" * (1024 * 1024))
    r_alert = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {"alertname": "DemoServiceTempDiskHigh", "service": "demo-service", "category": "disk"},
                    "fingerprint": "fp-chatops-disk",
                }
            ],
        },
    )
    inc_id = r_alert.json()["created_incidents"][0]
    rem_id = client.get(f"/api/v1/incidents/{inc_id}").json()["remediations"][0]["id"]

    exec_resp = client.post(
        "/api/v1/chatops/command",
        json={"text": f"执行 {rem_id}", "operator": "feishu:ou_alice"},
        headers={"X-OpsPilot-Token": "secret-token-123"},
    )
    assert exec_resp.status_code == 200
    body = exec_resp.json()
    assert body["ok"] is True
    assert body["remediation"]["status"] == "succeeded"
    assert body["incident"]["status"] == "resolved"
    assert not log_file.exists()

    # 3) 群消息「清理历史 0」安全清理已闭环记录
    prune_resp = client.post(
        "/api/v1/chatops/command",
        json={"text": "清理历史 0", "operator": "feishu:ou_alice"},
        headers={"X-OpsPilot-Token": "secret-token-123"},
    )
    assert prune_resp.status_code == 200
    assert prune_resp.json()["deleted_incidents"] == 1
    assert client.get(f"/api/v1/incidents/{inc_id}").status_code == 404


def test_chatops_feishu_challenge_and_dedup(tmp_path: Path):
    """验证飞书 url_verification 握手、@提及消息解析及 event_id 幂等防重放。"""
    kb_dir = Path(__file__).resolve().parents[2] / "knowledge_base"
    cfg = Settings(
        llm_mode="mock",
        database_path=tmp_path / "test_feishu.db",
        knowledge_base_dir=kb_dir,
        chaos_disk_dir=tmp_path / "chaos",
        chatops_verify_token="feishu-tok",
    )
    app = create_app(cfg, enable_reconciler=False)
    client = TestClient(app)

    ch = client.post(
        "/api/v1/chatops/feishu",
        json={"type": "url_verification", "token": "feishu-tok", "challenge": "abc-xyz"},
    )
    assert ch.status_code == 200
    assert ch.json() == {"challenge": "abc-xyz"}

    event_payload = {
        "header": {"event_id": "evt-001", "token": "feishu-tok"},
        "event": {
            "sender": {"sender_id": {"open_id": "ou_123"}},
            "message": {"content": '{"text": "@_user_1 状态"}'},
        },
    }
    first = client.post("/api/v1/chatops/feishu", json=event_payload)
    assert first.status_code == 200
    assert first.json()["ok"] is True
    assert "告警降噪率" in first.json()["reply"]

    dup = client.post("/api/v1/chatops/feishu", json=event_payload)
    assert dup.status_code == 200
    assert dup.json()["status"] == "duplicate_ignored"


def test_chatops_dingtalk_hmac_signature_and_reply(tmp_path: Path):
    """验证钉钉 Outgoing HMAC-SHA256 签名校验及 Markdown 直接回复格式。"""
    import base64
    import hashlib
    import hmac
    import time

    kb_dir = Path(__file__).resolve().parents[2] / "knowledge_base"
    cfg = Settings(
        llm_mode="mock",
        database_path=tmp_path / "test_dingtalk.db",
        knowledge_base_dir=kb_dir,
        chaos_disk_dir=tmp_path / "chaos",
        chatops_sign_secret="SEC_test_secret_888",
    )
    app = create_app(cfg, enable_reconciler=False)
    client = TestClient(app)

    ts = str(int(time.time() * 1000))
    bad = client.post(
        "/api/v1/chatops/dingtalk",
        json={"msgId": "dt-1", "text": {"content": " 帮助 "}},
        headers={"timestamp": ts, "sign": "invalid-sign"},
    )
    assert bad.status_code == 403

    digest = hmac.new(
        b"SEC_test_secret_888", f"{ts}\nSEC_test_secret_888".encode("utf-8"), hashlib.sha256
    ).digest()
    valid_sign = base64.b64encode(digest).decode("utf-8")

    ok = client.post(
        "/api/v1/chatops/dingtalk",
        json={"msgId": "dt-2", "senderNick": "张三", "text": {"content": "@OpsPilot 帮助"}},
        headers={"timestamp": ts, "sign": valid_sign},
    )
    assert ok.status_code == 200
    assert ok.json()["msgtype"] == "markdown"
    assert "清理历史" in ok.json()["markdown"]["text"]


def test_sop_knowledge_base_auto_file_watcher(tmp_path: Path):
    """验证新增或修改 SOP Markdown 文件后 reload_if_changed 自动感知并热重载。"""
    kb_dir = tmp_path / "kb"
    kb_dir.mkdir()
    (kb_dir / "01_test.md").write_text("# SOP-01\n- 故障类别：`cpu`\nCPU 飙升", encoding="utf-8")

    kb = SOPKnowledgeBase(kb_dir)
    assert len(kb.list_documents()) == 1
    assert kb.reload_if_changed() is None

    (kb_dir / "02_redis.md").write_text("# SOP-02\n- 故障类别：`redis`\nRedis 超时", encoding="utf-8")
    reloaded = kb.reload_if_changed()
    assert reloaded is not None
    assert reloaded["count"] == 2
    assert kb.search("Redis 超时")[0]["filename"] == "02_redis.md"


def test_auto_remediation_mttr_in_card_and_reconciler_no_race(tmp_path: Path):
    """回归验证：1) 自动自愈飞书卡片包含真实 MTTR（非 -s）；2) executing/remediating 状态不被巡检器并发抢占；3) 飞书非 0 业务码识别为失败。"""
    from unittest.mock import MagicMock, patch

    kb_dir = Path(__file__).resolve().parents[2] / "knowledge_base"
    chaos_dir = tmp_path / "chaos_disk"
    chaos_dir.mkdir(parents=True, exist_ok=True)
    log_file = chaos_dir / "mttr_card_test.log"
    log_file.write_bytes(b"0" * (2 * 1024 * 1024))

    import time

    cfg = Settings(
        llm_mode="mock",
        database_path=tmp_path / "test_mttr_card.db",
        knowledge_base_dir=kb_dir,
        chaos_disk_dir=chaos_dir,
        prometheus_url="http://127.0.0.1:19999",
        demo_service_url="http://127.0.0.1:19998",
        auto_remediate_l1=True,
        l1_auto_actions=["clean_temp_logs"],
        post_check_delay_seconds=0,
        chatops_provider="feishu",
        chatops_webhook_url="https://open.feishu.cn/open-apis/bot/v2/hook/mock-only",
    )
    from app.notify.chatops import ChatOpsNotifier

    app = create_app(cfg, enable_reconciler=False)
    captured_cards: list[tuple[str, str, str]] = []
    client = TestClient(app)

    def _capture_card(_self, title: str, markdown_body: str, color: str = "blue", **_kw) -> bool:
        captured_cards.append((title, markdown_body, color))
        return True

    with patch.object(ChatOpsNotifier, "_post_card", _capture_card):
        r = client.post(
            "/api/v1/alerts/webhook",
            json={
                "status": "firing",
                "alerts": [
                    {
                        "status": "firing",
                        "labels": {
                            "alertname": "DemoServiceTempDiskHigh",
                            "service": "demo-service",
                            "category": "disk",
                        },
                        "fingerprint": "fp-mttr-card",
                    }
                ],
            },
        )
    assert r.status_code == 200
    assert len(captured_cards) == 1
    title, body, color = captured_cards[0]
    assert color == "green"
    assert "AI 已自动自愈" in title
    assert "闭环 MTTR**：`-s`" not in body
    assert "闭环 MTTR**：`" in body

    # 验证 executing / remediating 状态下 Auto-Verify Reconciler 不会并发抢先核销
    db = app.state.db
    remediator = app.state.remediator
    now_ts = time.time()
    inc = db.create_incident(
        {
            "id": "INC-RACE-1",
            "service": "demo-service",
            "container": "opspilot-demo-service",
            "title": "竞态测试",
            "severity": "warning",
            "category": "disk",
            "status": "remediating",
            "raw_alert_count": 1,
            "alert_names": ["DemoServiceTempDiskHigh"],
            "fingerprints": ["fp-race"],
            "resolved_fingerprints": [],
            "created_at": now_ts,
            "updated_at": now_ts,
        }
    )
    db.create_remediation(
        {
            "id": "REM-RACE-1",
            "incident_id": inc["id"],
            "action": "clean_temp_logs",
            "target": str(chaos_dir),
            "risk_level": "L1",
            "reason": "test",
            "command_preview": "rm",
            "status": "pending_approval",
            "baseline_disk_mb": 110.0,
            "created_at": now_ts,
        }
    )
    assert remediator.reconcile_pending_proposals() == []
    assert db.get_remediation("REM-RACE-1")["status"] == "pending_approval"

    # 验证飞书 HTTP 200 但业务错误码非 0 时 _post_card 正确返回 False
    notifier = ChatOpsNotifier(cfg)
    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    mock_resp.json.return_value = {"code": 19024, "msg": "Key Words Not Match"}
    with patch("httpx.Client.post", return_value=mock_resp):
        assert notifier._post_card("Test", "Body") is False


def test_feishu_app_long_connection_auto_bind_and_unified_card(tmp_path: Path):
    """验证飞书企业自建应用长连接：自动绑定群聊、原消息回复卡片、防重放与单机器人统一主动推告警。"""
    import json
    from unittest.mock import MagicMock, patch

    kb_dir = Path(__file__).resolve().parents[2] / "knowledge_base"
    chaos_dir = tmp_path / "chaos_disk"
    chaos_dir.mkdir(parents=True, exist_ok=True)
    log_file = chaos_dir / "feishu_ws_test.log"
    log_file.write_bytes(b"0" * (2 * 1024 * 1024))

    cfg = Settings(
        llm_mode="mock",
        database_path=tmp_path / "test_feishu_ws.db",
        knowledge_base_dir=kb_dir,
        chaos_disk_dir=chaos_dir,
        prometheus_url="http://127.0.0.1:19999",
        demo_service_url="http://127.0.0.1:19998",
        auto_remediate_l1=True,
        l1_auto_actions=["clean_temp_logs"],
        post_check_delay_seconds=0,
        chatops_provider="none",
        chatops_webhook_url="",
        feishu_app_id="cli_mock_app",
        feishu_app_secret="sec_mock_secret",
    )
    app = create_app(cfg, enable_reconciler=False)
    client = TestClient(app)
    ws_runner = app.state.feishu_ws

    import httpx

    api_calls: list[tuple[str, dict]] = []
    orig_post = httpx.Client.post

    def _fake_post(self_cli, url, *args, **kwargs):
        url_str = str(url)
        if "open.feishu.cn" not in url_str:
            return orig_post(self_cli, url, *args, **kwargs)
        api_calls.append((url_str, kwargs.get("json") or {}))
        resp = MagicMock()
        resp.raise_for_status.return_value = None
        if "tenant_access_token" in url_str:
            resp.json.return_value = {"code": 0, "tenant_access_token": "t-mock-token", "expire": 7200}
        else:
            resp.json.return_value = {"code": 0, "msg": "success", "data": {"message_id": "om_reply_1"}}
        return resp

    with patch("httpx.Client.post", _fake_post):
        # 1) 群内 @机器人 发「在吗」：自动绑定群 ID 并回复原消息卡片
        r1 = ws_runner.process_feishu_event(
            event_id="evt-ws-001",
            message_id="om_in_001",
            chat_id="oc_ops_group_001",
            chat_type="group",
            sender_open_id="ou_user_1",
            sender_type="user",
            message_type="text",
            raw_content=json.dumps({"text": "@_user_1 在吗"}),
        )
        assert r1 is not None and r1["ok"] is True
        assert app.state.db.get_state("feishu_default_chat_id") == "oc_ops_group_001"
        assert any("/im/v1/messages/om_in_001/reply" in u for u, _ in api_calls)

        # 2) 重复 event_id 幂等忽略；机器人自身消息及图片消息自动忽略
        dup = ws_runner.process_feishu_event(
            event_id="evt-ws-001",
            message_id="om_in_001",
            chat_id="oc_ops_group_001",
            chat_type="group",
            sender_open_id="ou_user_1",
            sender_type="user",
            message_type="text",
            raw_content=json.dumps({"text": "@_user_1 在吗"}),
        )
        assert dup == {"status": "duplicate_ignored", "event_id": "evt-ws-001"}
        assert (
            ws_runner.process_feishu_event(
                event_id="evt-ws-bot",
                message_id="om_bot",
                chat_id="oc_ops_group_001",
                chat_type="group",
                sender_open_id="ou_bot",
                sender_type="app",
                message_type="text",
                raw_content=json.dumps({"text": "状态"}),
            )
            is None
        )
        assert (
            ws_runner.process_feishu_event(
                event_id="evt-ws-img",
                message_id="om_img",
                chat_id="oc_ops_group_001",
                chat_type="group",
                sender_open_id="ou_user_1",
                sender_type="user",
                message_type="image",
                raw_content="{}",
            )
            is None
        )

        # 3) 在新群发「绑定本群」切换默认推送群
        r_bind = ws_runner.process_feishu_event(
            event_id="evt-ws-002",
            message_id="om_in_002",
            chat_id="oc_ops_group_002",
            chat_type="group",
            sender_open_id="ou_user_1",
            sender_type="user",
            message_type="text",
            raw_content=json.dumps({"text": "@_user_1 绑定本群"}),
        )
        assert r_bind is not None and r_bind["ok"] is True
        assert app.state.db.get_state("feishu_default_chat_id") == "oc_ops_group_002"

        # 4) 触发主动告警：即使 CHATOPS_WEBHOOK_URL 为空，也由同一个飞书应用机器人推送自愈卡片到 oc_ops_group_002
        api_calls.clear()
        r_alert = client.post(
            "/api/v1/alerts/webhook",
            json={
                "status": "firing",
                "alerts": [
                    {
                        "status": "firing",
                        "labels": {
                            "alertname": "DemoServiceTempDiskHigh",
                            "service": "demo-service",
                            "category": "disk",
                        },
                        "fingerprint": "fp-feishu-ws-auto",
                    }
                ],
            },
        )
        assert r_alert.status_code == 200
        sent = [(u, body) for u, body in api_calls if u.endswith("/im/v1/messages")]
        assert len(sent) == 1
        assert sent[0][1]["receive_id"] == "oc_ops_group_002"
        assert sent[0][1]["msg_type"] == "interactive"
        assert "AI 已自动自愈" in sent[0][1]["content"]


def test_dual_track_ai_chat_and_interactive_card_button_approval(tmp_path: Path):
    """验证企业级双轨路由：自然语言问答走只读 AI 助手；口语修复不越权并弹出交互确认按钮；点击按钮安全执行并原地更新卡片。"""
    import json
    from unittest.mock import MagicMock, patch
    import httpx

    kb_dir = Path(__file__).resolve().parents[2] / "knowledge_base"
    chaos_dir = tmp_path / "chaos_disk"
    chaos_dir.mkdir(parents=True, exist_ok=True)
    log_file = chaos_dir / "card_btn_test.log"
    log_file.write_bytes(b"0" * (2 * 1024 * 1024))

    cfg = Settings(
        llm_mode="mock",
        database_path=tmp_path / "test_dual_track.db",
        knowledge_base_dir=kb_dir,
        chaos_disk_dir=chaos_dir,
        prometheus_url="http://127.0.0.1:19999",
        demo_service_url="http://127.0.0.1:19998",
        auto_remediate_l1=False,
        post_check_delay_seconds=0,
        chatops_provider="none",
        feishu_app_id="cli_mock_app",
        feishu_app_secret="sec_mock_secret",
        feishu_chat_id="oc_ops_group_btn",
    )
    app = create_app(cfg, enable_reconciler=False)
    client = TestClient(app)
    ws_runner = app.state.feishu_ws

    post_calls: list[tuple[str, dict]] = []
    patch_calls: list[tuple[str, dict]] = []
    orig_post = httpx.Client.post

    def _fake_post(self_cli, url, *args, **kwargs):
        url_str = str(url)
        if "open.feishu.cn" not in url_str:
            return orig_post(self_cli, url, *args, **kwargs)
        post_calls.append((url_str, kwargs.get("json") or {}))
        resp = MagicMock()
        resp.raise_for_status.return_value = None
        if "tenant_access_token" in url_str:
            resp.json.return_value = {"code": 0, "tenant_access_token": "t-mock-btn", "expire": 7200}
        else:
            resp.json.return_value = {"code": 0, "msg": "success", "data": {"message_id": "om_card_1"}}
        return resp

    def _fake_patch(_self_cli, url, *args, **kwargs):
        patch_calls.append((str(url), kwargs.get("json") or {}))
        resp = MagicMock()
        resp.raise_for_status.return_value = None
        resp.json.return_value = {"code": 0, "msg": "success"}
        return resp

    with patch("httpx.Client.post", _fake_post), patch("httpx.Client.patch", _fake_patch):
        # 1) 自由自然语言提问「你是谁」走轨道 2 只读 AI 助手，不再返回“未识别指令”
        r_who = ws_runner.process_feishu_event(
            event_id="evt-nl-1",
            message_id="om_nl_1",
            chat_id="oc_ops_group_btn",
            chat_type="group",
            sender_open_id="ou_sre",
            sender_type="user",
            message_type="text",
            raw_content=json.dumps({"text": "@_user_1 你是谁"}),
        )
        assert r_who is not None and r_who["ok"] is True
        assert r_who.get("ai_chat") is True
        assert "OpsPilot" in r_who["reply"]
        assert "未识别" not in r_who["reply"]

        # 2) 制造待处置故障，然后口语说「帮我把刚才那个故障修了吧」：绝不越权执行，必须返回带二次确认弹窗的按钮卡片
        r_alert = client.post(
            "/api/v1/alerts/webhook",
            json={
                "status": "firing",
                "alerts": [
                    {
                        "status": "firing",
                        "labels": {
                            "alertname": "DemoServiceTempDiskHigh",
                            "service": "demo-service",
                            "category": "disk",
                        },
                        "fingerprint": "fp-btn-disk",
                    }
                ],
            },
        )
        inc_id = r_alert.json()["created_incidents"][0]
        rem_id = client.get(f"/api/v1/incidents/{inc_id}").json()["remediations"][0]["id"]

        r_ask_fix = ws_runner.process_feishu_event(
            event_id="evt-nl-2",
            message_id="om_nl_2",
            chat_id="oc_ops_group_btn",
            chat_type="group",
            sender_open_id="ou_sre",
            sender_type="user",
            message_type="text",
            raw_content=json.dumps({"text": "@_user_1 帮我把刚才那个故障修了吧"}),
        )
        assert r_ask_fix is not None and r_ask_fix["ok"] is True
        assert log_file.exists()  # 安全红线：自由口语绝不越权执行
        buttons = r_ask_fix.get("action_buttons") or []
        assert len(buttons) == 2
        assert buttons[0]["value"]["op"] == "approve"
        assert buttons[0]["value"]["rem_id"] == rem_id
        assert "confirm" in buttons[0]  # 二次确认防误触弹窗

        # 3) 模拟运维人员点击卡片「✅ 确认执行修复」按钮：安全执行、删除日志、事件闭环、原地 PATCH 更新卡片
        act_res = ws_runner.process_card_action(
            event_id="evt-btn-approve-1",
            action_value={"op": "approve", "rem_id": rem_id, "inc_id": inc_id},
            operator_open_id="ou_sre",
            open_message_id="om_card_1",
            open_chat_id="oc_ops_group_btn",
            run_async=False,
        )
        assert act_res["toast_type"] == "info"
        assert act_res["card"] is not None
        assert not log_file.exists()
        assert app.state.db.get_remediation(rem_id)["status"] == "succeeded"
        assert app.state.db.get_incident(inc_id)["status"] == "resolved"
        assert any("/im/v1/messages/om_card_1" in u for u, _ in patch_calls)

        # 4) 模拟在已处理的卡片上再次点击按钮：幂等提示不报错
        dup_click = ws_runner.process_card_action(
            event_id="evt-btn-approve-2",
            action_value={"op": "approve", "rem_id": rem_id, "inc_id": inc_id},
            operator_open_id="ou_sre",
            open_message_id="om_card_1",
            open_chat_id="oc_ops_group_btn",
            run_async=False,
        )
        assert dup_click["toast_type"] == "info"
        assert "succeeded" in dup_click["toast_content"]

        # 5) 模拟点击「❌ 驳回提案」按钮
        r_alert2 = client.post(
            "/api/v1/alerts/webhook",
            json={
                "status": "firing",
                "alerts": [
                    {
                        "status": "firing",
                        "labels": {
                            "alertname": "DemoServiceDown",
                            "service": "demo-service",
                            "category": "availability",
                        },
                        "fingerprint": "fp-btn-reject",
                    }
                ],
            },
        )
        inc2 = r_alert2.json()["created_incidents"][0]
        rem2 = client.get(f"/api/v1/incidents/{inc2}").json()["remediations"][0]["id"]
        rej_res = ws_runner.process_card_action(
            event_id="evt-btn-reject-1",
            action_value={"op": "reject", "rem_id": rem2, "inc_id": inc2},
            operator_open_id="ou_sre",
            open_message_id="om_card_2",
            open_chat_id="oc_ops_group_btn",
            run_async=False,
        )
        assert rej_res["toast_type"] == "success"
        assert app.state.db.get_remediation(rem2)["status"] == "rejected"


def test_natural_language_toggle_auto_and_prune_interactive_buttons(tmp_path: Path):
    """验证口语说「帮我关闭自愈功能」「帮我清理 7 天前历史记录」均秒级弹出交互确认按钮卡片，点击后安全生效。"""
    import json
    from unittest.mock import MagicMock, patch
    import httpx

    kb_dir = Path(__file__).resolve().parents[2] / "knowledge_base"
    cfg = Settings(
        llm_mode="mock",
        database_path=tmp_path / "test_nl_buttons.db",
        knowledge_base_dir=kb_dir,
        chaos_disk_dir=tmp_path / "chaos",
        prometheus_url="http://127.0.0.1:19999",
        demo_service_url="http://127.0.0.1:19998",
        auto_remediate_l1=True,
        feishu_app_id="cli_mock_app",
        feishu_app_secret="sec_mock_secret",
        feishu_chat_id="oc_ops_nl",
    )
    app = create_app(cfg, enable_reconciler=False)
    ws_runner = app.state.feishu_ws

    orig_post = httpx.Client.post

    def _fake_post(self_cli, url, *args, **kwargs):
        url_str = str(url)
        if "open.feishu.cn" not in url_str:
            return orig_post(self_cli, url, *args, **kwargs)
        resp = MagicMock()
        resp.raise_for_status.return_value = None
        if "tenant_access_token" in url_str:
            resp.json.return_value = {"code": 0, "tenant_access_token": "t-nl", "expire": 7200}
        else:
            resp.json.return_value = {"code": 0, "msg": "success"}
        return resp

    with patch("httpx.Client.post", _fake_post):
        # 1) 口语「帮我关闭自愈功能」：先不直接变更，必须弹出 [确认关闭自动自愈] + [取消] 按钮
        r_off = ws_runner.process_feishu_event(
            event_id="evt-t-1",
            message_id="om_t_1",
            chat_id="oc_ops_nl",
            chat_type="group",
            sender_open_id="ou_sre",
            sender_type="user",
            message_type="text",
            raw_content=json.dumps({"text": "@_user_1 帮我关闭自愈功能"}),
        )
        assert cfg.auto_remediate_l1 is True  # 未点击确认前绝不擅自变更
        btns = r_off.get("action_buttons") or []
        assert len(btns) == 2
        assert btns[0]["value"] == {"op": "toggle_auto", "enabled": False}
        assert btns[1]["value"]["op"] == "cancel"

        # 2) 点击「确认关闭自动自愈」按钮：正式生效并原地返回橙色已关闭卡片
        act_off = ws_runner.process_card_action(
            event_id="evt-c-1",
            action_value={"op": "toggle_auto", "enabled": False},
            operator_open_id="ou_sre",
            open_message_id="om_t_1",
            open_chat_id="oc_ops_nl",
        )
        assert act_off["toast_type"] == "success"
        assert cfg.auto_remediate_l1 is False
        assert act_off["card"]["header"]["template"] == "orange"

        # 3) 口语「帮我清理 7 天前的历史记录」：弹出 [确认清理历史（保留 7 天）] 按钮并点击生效
        r_prune = ws_runner.process_feishu_event(
            event_id="evt-t-2",
            message_id="om_t_2",
            chat_id="oc_ops_nl",
            chat_type="group",
            sender_open_id="ou_sre",
            sender_type="user",
            message_type="text",
            raw_content=json.dumps({"text": "@_user_1 帮我清理 7 天前的历史记录"}),
        )
        pbtns = r_prune.get("action_buttons") or []
        assert len(pbtns) == 2
        assert pbtns[0]["value"] == {"op": "prune", "days": 7}

        act_prune = ws_runner.process_card_action(
            event_id="evt-c-2",
            action_value={"op": "prune", "days": 7},
            operator_open_id="ou_sre",
            open_message_id="om_t_2",
            open_chat_id="oc_ops_nl",
        )
        assert act_prune["toast_type"] == "success"
        assert act_prune["card"]["header"]["template"] == "green"

        # 4) 点击「取消」按钮：安全取消不产生变更
        act_cancel = ws_runner.process_card_action(
            event_id="evt-c-3",
            action_value={"op": "cancel", "label": "清理历史数据"},
            operator_open_id="ou_sre",
            open_message_id="om_t_3",
            open_chat_id="oc_ops_nl",
        )
        assert act_cancel["toast_type"] == "info"
        assert act_cancel["card"]["header"]["template"] == "grey"

        # 5) 纯咨询句「现在自动自愈开着吗？」不误弹变更按钮，走只读问答
        r_q = ws_runner.process_feishu_event(
            event_id="evt-t-3",
            message_id="om_t_4",
            chat_id="oc_ops_nl",
            chat_type="group",
            sender_open_id="ou_sre",
            sender_type="user",
            message_type="text",
            raw_content=json.dumps({"text": "@_user_1 现在自动自愈开着吗？"}),
        )
        assert r_q is not None and r_q.get("action_buttons") is None
