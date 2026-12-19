import base64
import hashlib
import hmac
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx
from fastapi.testclient import TestClient

from app.agent.rag import SOPKnowledgeBase
from app.agent.tools import redact_sensitive
from app.config import Settings
from app.main import create_app
from app.notify.chatops import ChatOpsNotifier


def _make_fake_docker(
    *,
    running: bool = False,
    status: str = "exited",
    oom_killed: bool = False,
    health: str = "healthy",
    started_at: str | None = None,
):
    """构造可复用的轻量 Fake Docker 客户端，支持验证容器启停、重启时间与健康复检。"""
    restarted: list[str] = []
    started_ts = started_at or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    state_box = {
        "running": running,
        "status": status,
        "oom_killed": oom_killed,
        "health": health,
        "started_at": started_ts,
    }

    class _FakeContainer:
        def __init__(self, name: str):
            self.name = name

        @property
        def status(self):
            return state_box["status"]

        @property
        def attrs(self):
            return {
                "State": {
                    "Status": state_box["status"],
                    "Running": state_box["running"],
                    "OOMKilled": state_box["oom_killed"],
                    "ExitCode": 0 if state_box["running"] else 137,
                    "StartedAt": state_box["started_at"],
                    "Health": {"Status": state_box["health"]} if state_box["health"] else {},
                },
                "RestartCount": len(restarted),
                "HostConfig": {"Memory": 256 * 1024 * 1024},
            }

        def reload(self):
            pass

        def restart(self, timeout=10):
            restarted.append(self.name)
            state_box["running"] = True
            state_box["status"] = "running"
            state_box["oom_killed"] = False
            state_box["started_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        def start(self):
            self.restart()

        def logs(self, tail=40, timestamps=False):
            return b"INFO app started\nERROR connection timeout"

    class _FakeContainers:
        def get(self, name: str):
            return _FakeContainer(name)

    class _FakeDockerClient:
        containers = _FakeContainers()

    return _FakeDockerClient(), restarted, state_box


def _make_feishu_mock_post(calls: list[tuple[str, dict]] | None = None, msg_id: str = "om_reply_1"):
    """测试共用：拦截发往 open.feishu.cn 的 POST 请求，透传本地 TestClient 请求。"""
    orig_post = httpx.Client.post

    def _fake_post(self_cli, url, *args, **kwargs):
        url_str = str(url)
        if "open.feishu.cn" not in url_str:
            return orig_post(self_cli, url, *args, **kwargs)
        if calls is not None:
            calls.append((url_str, kwargs.get("json") or {}))
        resp = MagicMock()
        resp.raise_for_status.return_value = None
        if "tenant_access_token" in url_str:
            resp.json.return_value = {"code": 0, "tenant_access_token": "t-mock-token", "expire": 7200}
        else:
            resp.json.return_value = {"code": 0, "msg": "success", "data": {"message_id": msg_id}}
        return resp

    return _fake_post


def _base_cfg(tmp_path: Path, name: str, **overrides) -> Settings:
    kb_dir = Path(__file__).resolve().parents[2] / "knowledge_base"
    defaults = dict(
        llm_mode="mock",
        llm_api_key="",
        database_path=tmp_path / f"{name}.db",
        knowledge_base_dir=kb_dir,
        prometheus_url="http://127.0.0.1:19999",
        auto_remediate_l1=False,
        managed_containers=["order-api"],
        post_check_delay_seconds=0,
        chatops_provider="none",
        chatops_webhook_url="",
    )
    defaults.update(overrides)
    return Settings(**defaults)


def test_rag_sop_matching_and_reload():
    """验证通用生产 SOP 知识库加载、BM25 精准检索与热重载。"""
    kb_dir = Path(__file__).resolve().parents[2] / "knowledge_base"
    kb = SOPKnowledgeBase(kb_dir)
    docs = kb.list_documents()
    assert len(docs) >= 5

    hits_oom = kb.search("ContainerOOMKilled 内存溢出 ExitCode 137", top_k=2)
    assert hits_oom and hits_oom[0]["filename"] == "02_memory_oom.md"

    hits_disk = kb.search("HostRootDiskLow 宿主机 根分区 磁盘 空间不足", top_k=2)
    assert hits_disk and hits_disk[0]["filename"] == "04_disk_pressure.md"

    hits_down = kb.search("ServiceProbeFailed 探活失败 容器宕机", top_k=2)
    assert hits_down and hits_down[0]["filename"] == "05_service_down.md"

    reloaded = kb.reload()
    assert reloaded["count"] == len(docs)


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


def test_sensitive_log_redaction():
    """验证日志敏感信息脱敏（防止 API Key / Password / Token 泄露给外部模型）。"""
    raw = "ERROR auth failed api_key=sk-1234567890abcdef password='my_secret_pwd' token: abc_999"
    redacted = redact_sensitive(raw)
    assert "sk-1234567890abcdef" not in redacted
    assert "my_secret_pwd" not in redacted
    assert "abc_999" not in redacted
    assert "***REDACTED***" in redacted


def test_alert_storm_noise_reduction_and_resolution(tmp_path: Path):
    """验证三层降噪：20 条复合风暴告警收敛为 1 个 Incident（降噪率 95%），并支持 resolved 自动闭环。"""
    app = create_app(_base_cfg(tmp_path, "storm"), enable_reconciler=False)
    client = TestClient(app)

    storm_alerts = []
    for i in range(20):
        name = ["ContainerHighCPU", "ServiceSlowResponse", "ServiceProbeFailed"][i % 3]
        sev = "critical" if name == "ServiceProbeFailed" else "warning"
        storm_alerts.append(
            {
                "status": "firing",
                "labels": {
                    "alertname": name,
                    "service": "order-api",
                    "container": "order-api",
                    "severity": sev,
                },
                "annotations": {"summary": f"order-api 触发 {name} (#{i})"},
                "fingerprint": f"fp-{name}-{i % 4}",
            }
        )

    r = client.post("/api/v1/alerts/webhook", json={"status": "firing", "alerts": storm_alerts})
    assert r.status_code == 200
    body = r.json()
    assert len(body["created_incidents"]) == 1
    inc_id = body["created_incidents"][0]

    stats = client.get("/api/v1/dashboard/stats").json()
    assert stats["total_firing_alerts"] == 20
    assert stats["total_incidents"] == 1
    assert stats["noise_reduction_rate"] == 95.0

    detail = client.get(f"/api/v1/incidents/{inc_id}").json()
    assert detail["incident"]["severity"] == "critical"
    assert detail["incident"]["diagnosis"] is not None

    resolved_alerts = [{**a, "status": "resolved"} for a in storm_alerts[:12]]
    r_res = client.post("/api/v1/alerts/webhook", json={"status": "resolved", "alerts": resolved_alerts})
    assert inc_id in r_res.json()["resolved_incidents"]
    assert client.get(f"/api/v1/incidents/{inc_id}").json()["incident"]["status"] == "resolved"


def test_container_restart_approval_and_docker_post_check(tmp_path: Path):
    """验证容器宕机告警 -> 生成提案 -> expected_action 防呆校验 -> 审批重启 + Docker 健康复检闭环。"""
    app = create_app(_base_cfg(tmp_path, "approve", managed_containers=["order-api"]), enable_reconciler=False)
    fake_docker, restarted, _ = _make_fake_docker(running=False, status="exited")
    app.state.remediator._docker_client = fake_docker
    client = TestClient(app)

    r = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "ServiceProbeFailed",
                        "service": "order-api",
                        "container": "order-api",
                        "severity": "critical",
                        "category": "availability",
                    },
                    "fingerprint": "fp-order-down",
                }
            ],
        },
    )
    inc_id = r.json()["created_incidents"][0]
    rem = client.get(f"/api/v1/incidents/{inc_id}").json()["remediations"][0]
    assert rem["action"] == "restart_container"
    assert rem["target"] == "order-api"

    # 防呆校验：传错 expected_action 必须拒绝
    bad = client.post(
        f"/api/v1/remediations/{rem['id']}/approve",
        json={"operator": "sre-alice", "expected_action": "manual_escalation"},
    )
    assert bad.status_code == 400

    ok = client.post(
        f"/api/v1/remediations/{rem['id']}/approve",
        json={"operator": "sre-alice", "expected_action": "restart_container"},
    )
    assert ok.status_code == 200
    assert "order-api" in restarted
    assert ok.json()["remediation"]["status"] == "succeeded"
    assert ok.json()["remediation"]["post_check_status"] == "passed"
    assert ok.json()["incident"]["status"] == "resolved"
    assert ok.json()["incident"]["mttr_seconds"] is not None


def test_whitelisted_auto_remediation_cooldown_and_unmanaged_block(tmp_path: Path):
    """验证托管容器自动重启、冷却期护栏拦截（状态回归 awaiting_approval）以及未托管数据库严格拦截。"""
    cfg = _base_cfg(
        tmp_path,
        "guardrail",
        auto_remediate_l1=True,
        l1_auto_actions=["restart_container"],
        managed_containers=["order-api"],
        remediation_cooldown_seconds=300,
    )
    app = create_app(cfg, enable_reconciler=False)
    fake_docker, restarted, _ = _make_fake_docker(running=False, status="exited")
    app.state.remediator._docker_client = fake_docker
    client = TestClient(app)

    # 1) 白名单无状态容器 order-api 首次故障自动自愈闭环
    r1 = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "ServiceProbeFailed",
                        "service": "order-api",
                        "container": "order-api",
                        "severity": "critical",
                    },
                    "fingerprint": "fp-auto-1",
                }
            ],
        },
    )
    inc1 = r1.json()["created_incidents"][0]
    d1 = client.get(f"/api/v1/incidents/{inc1}").json()
    assert restarted == ["order-api"]
    assert d1["incident"]["status"] == "resolved"
    assert d1["remediations"][0]["approved_by"] == "auto-l1-policy"

    # 2) 冷却期内同一容器再次告警 -> 触发冷却护栏拦截，且事件置回 awaiting_approval（不滞留 diagnosing）
    r2 = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "ServiceProbeFailed",
                        "service": "order-api",
                        "container": "order-api",
                        "severity": "critical",
                    },
                    "fingerprint": "fp-auto-2",
                }
            ],
        },
    )
    inc2 = r2.json()["created_incidents"][0]
    d2 = client.get(f"/api/v1/incidents/{inc2}").json()
    assert d2["remediations"][0]["status"] == "blocked_guardrail"
    assert d2["incident"]["status"] == "awaiting_approval"

    # 3) 未在白名单内的有状态数据库 prod-mysql -> 严禁自动重启，保留人工审批态
    r3 = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "ServiceProbeFailed",
                        "service": "prod-mysql",
                        "container": "prod-mysql",
                        "severity": "critical",
                    },
                    "fingerprint": "fp-mysql-down",
                }
            ],
        },
    )
    inc3 = r3.json()["created_incidents"][0]
    d3 = client.get(f"/api/v1/incidents/{inc3}").json()
    assert "prod-mysql" not in restarted
    assert d3["incident"]["status"] == "awaiting_approval"
    assert d3["remediations"][0]["status"] == "pending_approval"


def test_host_disk_alert_always_manual_escalation(tmp_path: Path):
    """验证宿主机/磁盘告警即使开启自动自愈也始终转 manual_escalation，绝不自动删文件。"""
    cfg = _base_cfg(tmp_path, "host_disk", auto_remediate_l1=True, managed_containers=["order-api"])
    app = create_app(cfg, enable_reconciler=False)
    client = TestClient(app)

    r = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "HostRootDiskLow",
                        "service": "cloud-host",
                        "severity": "critical",
                        "category": "disk",
                    },
                    "fingerprint": "fp-host-disk",
                }
            ],
        },
    )
    inc_id = r.json()["created_incidents"][0]
    d = client.get(f"/api/v1/incidents/{inc_id}").json()
    assert d["incident"]["status"] == "awaiting_approval"
    assert d["remediations"][0]["action"] == "manual_escalation"


def test_api_root_health_and_grafana_prometheus_metrics(tmp_path: Path):
    """验证后端接口、健康检查及面向 Grafana 的 Prometheus Gauge 同步。"""
    app = create_app(_base_cfg(tmp_path, "metrics"), enable_reconciler=False)
    client = TestClient(app)

    assert client.get("/").json()["service"] == "OpsPilot AIOps Backend"
    assert client.get("/health").json()["status"] == "ok"

    client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {"alertname": "ContainerHighCPU", "service": "pay-api", "container": "pay-api"},
                    "fingerprint": "fp-metrics-1",
                }
            ],
        },
    )
    text = client.get("/metrics").text
    assert "opspilot_incidents_count 1.0" in text
    assert "opspilot_recent_incident_info{" in text
    assert 'target_service="pay-api"' in text


def test_auto_verify_reconciler_detects_native_restart_without_false_positive(tmp_path: Path):
    """验证 Auto-Verify Reconciler 严格因果判定：未重启绝不误判，人工 docker restart 后自动复检核销。"""
    app = create_app(_base_cfg(tmp_path, "reconciler", managed_containers=["order-api"]), enable_reconciler=False)
    old_started = datetime.fromtimestamp(time.time() - 3600, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    fake_docker, _, state_box = _make_fake_docker(
        running=True, status="running", started_at=old_started
    )
    app.state.remediator._docker_client = fake_docker
    client = TestClient(app)

    r = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "ServiceProbeFailed",
                        "service": "order-api",
                        "container": "order-api",
                        "severity": "critical",
                    },
                    "fingerprint": "fp-rec-1",
                }
            ],
        },
    )
    inc_id = r.json()["created_incidents"][0]
    rem_id = client.get(f"/api/v1/incidents/{inc_id}").json()["remediations"][0]["id"]

    # 容器虽然 running，但启动时间早于故障时间 -> 绝不误判核销
    assert app.state.remediator.reconcile_pending_proposals() == []
    assert client.get(f"/api/v1/incidents/{inc_id}").json()["incident"]["status"] == "awaiting_approval"

    # 模拟运维亲手执行 docker restart order-api -> StartedAt 更新到故障创建时间之后
    state_box["started_at"] = datetime.fromtimestamp(time.time() + 5, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    verified = app.state.remediator.reconcile_pending_proposals()
    assert verified == [rem_id]

    detail = client.get(f"/api/v1/incidents/{inc_id}").json()
    assert detail["incident"]["status"] == "resolved"
    assert detail["remediations"][0]["approved_by"] == "auto-verify-reconciler"


def test_active_only_filter_audit_filter_and_safe_prune(tmp_path: Path):
    """验证 active_only 过滤、审计筛选及安全历史清理（绝不删除活跃故障）。"""
    app = create_app(_base_cfg(tmp_path, "prune"), enable_reconciler=False)
    client = TestClient(app)

    r1 = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {"alertname": "ContainerHighCPU", "service": "svc-a", "container": "svc-a"},
                    "fingerprint": "fp-a",
                }
            ],
        },
    )
    inc1 = r1.json()["created_incidents"][0]
    client.post(f"/api/v1/incidents/{inc1}/resolve", json={"operator": "sre", "comment": "done"})

    r2 = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {"alertname": "ServiceProbeFailed", "service": "svc-b", "container": "svc-b"},
                    "fingerprint": "fp-b",
                }
            ],
        },
    )
    inc2 = r2.json()["created_incidents"][0]

    active = client.get("/api/v1/incidents?active_only=true").json()["items"]
    assert [i["id"] for i in active] == [inc2]

    pruned = client.post("/api/v1/maintenance/prune?days=0").json()
    assert pruned["deleted_incidents"] == 1
    assert client.get(f"/api/v1/incidents/{inc1}").status_code == 404
    assert client.get(f"/api/v1/incidents/{inc2}").status_code == 200


def test_chatops_remote_approve_and_prune_via_command(tmp_path: Path):
    """验证通过群聊消息远程批准重启白名单容器、清理历史记录以及 Token 鉴权保护。"""
    cfg = _base_cfg(
        tmp_path,
        "chatops_cmd",
        managed_containers=["order-api"],
        chatops_verify_token="secret-token-123",
    )
    app = create_app(cfg, enable_reconciler=False)
    fake_docker, restarted, _ = _make_fake_docker(running=False, status="exited")
    app.state.remediator._docker_client = fake_docker
    client = TestClient(app)

    bad = client.post(
        "/api/v1/chatops/command",
        json={"text": "状态"},
        headers={"X-OpsPilot-Token": "wrong-token"},
    )
    assert bad.status_code == 403

    r_alert = client.post(
        "/api/v1/alerts/webhook",
        json={
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {"alertname": "ServiceProbeFailed", "service": "order-api", "container": "order-api"},
                    "fingerprint": "fp-chatops-restart",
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
    assert "order-api" in restarted
    assert body["incident"]["status"] == "resolved"

    prune_resp = client.post(
        "/api/v1/chatops/command",
        json={"text": "清理历史 0", "operator": "feishu:ou_alice"},
        headers={"X-OpsPilot-Token": "secret-token-123"},
    )
    assert prune_resp.json()["deleted_incidents"] == 1
    assert client.get(f"/api/v1/incidents/{inc_id}").status_code == 404


def test_chatops_feishu_challenge_and_dedup(tmp_path: Path):
    """验证飞书 url_verification 握手、@提及消息解析及 event_id 幂等防重放。"""
    app = create_app(_base_cfg(tmp_path, "feishu_http", chatops_verify_token="feishu-tok"), enable_reconciler=False)
    client = TestClient(app)

    ch = client.post(
        "/api/v1/chatops/feishu",
        json={"type": "url_verification", "token": "feishu-tok", "challenge": "abc-xyz"},
    )
    assert ch.status_code == 200 and ch.json() == {"challenge": "abc-xyz"}

    event_payload = {
        "header": {"event_id": "evt-001", "token": "feishu-tok"},
        "event": {
            "sender": {"sender_id": {"open_id": "ou_123"}},
            "message": {"content": '{"text": "@_user_1 状态"}'},
        },
    }
    first = client.post("/api/v1/chatops/feishu", json=event_payload)
    assert first.status_code == 200 and first.json()["ok"] is True
    assert "告警降噪率" in first.json()["reply"]

    dup = client.post("/api/v1/chatops/feishu", json=event_payload)
    assert dup.json()["status"] == "duplicate_ignored"


def test_chatops_dingtalk_hmac_signature_and_reply(tmp_path: Path):
    """验证钉钉 Outgoing HMAC-SHA256 签名校验及 Markdown 直接回复格式。"""
    app = create_app(_base_cfg(tmp_path, "dingtalk", chatops_sign_secret="SEC_test_secret_888"), enable_reconciler=False)
    client = TestClient(app)

    ts = str(int(time.time() * 1000))
    assert (
        client.post(
            "/api/v1/chatops/dingtalk",
            json={"msgId": "dt-1", "text": {"content": " 帮助 "}},
            headers={"timestamp": ts, "sign": "invalid-sign"},
        ).status_code
        == 403
    )

    digest = hmac.new(
        b"SEC_test_secret_888", f"{ts}\nSEC_test_secret_888".encode("utf-8"), hashlib.sha256
    ).digest()
    valid_sign = base64.b64encode(digest).decode("utf-8")

    ok = client.post(
        "/api/v1/chatops/dingtalk",
        json={"msgId": "dt-2", "senderNick": "张三", "text": {"content": "@OpsPilot 帮助"}},
        headers={"timestamp": ts, "sign": valid_sign},
    )
    assert ok.status_code == 200 and ok.json()["msgtype"] == "markdown"
    assert "清理历史" in ok.json()["markdown"]["text"]


def test_auto_remediation_mttr_in_card_and_reconciler_no_race(tmp_path: Path):
    """回归验证：1) 自动自愈卡片包含真实 MTTR；2) remediating 状态不被巡检器抢占；3) 飞书非 0 业务码识别为失败。"""
    cfg = _base_cfg(
        tmp_path,
        "mttr_card",
        auto_remediate_l1=True,
        l1_auto_actions=["restart_container"],
        managed_containers=["order-api"],
        chatops_provider="feishu",
        chatops_webhook_url="https://open.feishu.cn/open-apis/bot/v2/hook/mock-only",
    )
    app = create_app(cfg, enable_reconciler=False)
    fake_docker, _, _ = _make_fake_docker(running=False, status="exited")
    app.state.remediator._docker_client = fake_docker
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
                            "alertname": "ServiceProbeFailed",
                            "service": "order-api",
                            "container": "order-api",
                            "severity": "critical",
                        },
                        "fingerprint": "fp-mttr-card",
                    }
                ],
            },
        )
    assert r.status_code == 200 and len(captured_cards) == 1
    title, body, color = captured_cards[0]
    assert color == "green" and "AI 已自动自愈" in title
    assert "闭环 MTTR**：`-s`" not in body and "闭环 MTTR**：`" in body

    # 验证 remediating 状态下 Auto-Verify Reconciler 不会并发抢先核销
    db = app.state.db
    now_ts = time.time()
    inc = db.create_incident(
        {
            "id": "INC-RACE-1",
            "service": "order-api",
            "container": "order-api",
            "title": "竞态测试",
            "severity": "critical",
            "category": "availability",
            "status": "remediating",
            "raw_alert_count": 1,
            "alert_names": ["ServiceProbeFailed"],
            "fingerprints": ["fp-race"],
            "resolved_fingerprints": [],
            "created_at": now_ts - 10,
            "updated_at": now_ts - 10,
        }
    )
    db.create_remediation(
        {
            "id": "REM-RACE-1",
            "incident_id": inc["id"],
            "action": "restart_container",
            "target": "order-api",
            "risk_level": "L2",
            "reason": "test",
            "command_preview": "docker restart order-api",
            "status": "pending_approval",
            "created_at": now_ts - 10,
        }
    )
    assert app.state.remediator.reconcile_pending_proposals() == []
    assert db.get_remediation("REM-RACE-1")["status"] == "pending_approval"

    # 验证 HTTP 200 但业务错误码非 0 时 _post_card 正确返回 False
    notifier = ChatOpsNotifier(cfg)
    mock_resp = MagicMock()
    mock_resp.raise_for_status.return_value = None
    mock_resp.json.return_value = {"code": 19024, "msg": "Key Words Not Match"}
    with patch("httpx.Client.post", return_value=mock_resp):
        assert notifier._post_card("Test", "Body") is False


def test_feishu_app_long_connection_auto_bind_and_unified_card(tmp_path: Path):
    """验证飞书长连接自动绑定群聊、原消息回复卡片、防重放与单机器人统一主动推告警。"""
    cfg = _base_cfg(
        tmp_path,
        "feishu_ws",
        auto_remediate_l1=True,
        l1_auto_actions=["restart_container"],
        managed_containers=["order-api"],
        feishu_app_id="cli_mock_app",
        feishu_app_secret="sec_mock_secret",
    )
    app = create_app(cfg, enable_reconciler=False)
    fake_docker, _, _ = _make_fake_docker(running=False, status="exited")
    app.state.remediator._docker_client = fake_docker
    client = TestClient(app)
    ws_runner = app.state.feishu_ws

    api_calls: list[tuple[str, dict]] = []
    with patch("httpx.Client.post", _make_feishu_mock_post(api_calls)):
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

        assert (
            ws_runner.process_feishu_event(
                event_id="evt-ws-001",
                message_id="om_in_001",
                chat_id="oc_ops_group_001",
                chat_type="group",
                sender_open_id="ou_user_1",
                sender_type="user",
                message_type="text",
                raw_content=json.dumps({"text": "@_user_1 在吗"}),
            )
            == {"status": "duplicate_ignored", "event_id": "evt-ws-001"}
        )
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

        api_calls.clear()
        r_alert = client.post(
            "/api/v1/alerts/webhook",
            json={
                "status": "firing",
                "alerts": [
                    {
                        "status": "firing",
                        "labels": {
                            "alertname": "ServiceProbeFailed",
                            "service": "order-api",
                            "container": "order-api",
                            "severity": "critical",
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
        assert "AI 已自动自愈" in sent[0][1]["content"]


def test_dual_track_ai_chat_and_interactive_card_button_approval(tmp_path: Path):
    """验证双轨智能对话、口语修复防越权弹按钮以及点击卡片按钮安全重启容器与原地刷新卡片。"""
    cfg = _base_cfg(
        tmp_path,
        "dual_track",
        auto_remediate_l1=False,
        managed_containers=["order-api"],
        feishu_app_id="cli_mock_app",
        feishu_app_secret="sec_mock_secret",
        feishu_chat_id="oc_ops_group_btn",
    )
    app = create_app(cfg, enable_reconciler=False)
    fake_docker, restarted, _ = _make_fake_docker(running=False, status="exited")
    app.state.remediator._docker_client = fake_docker
    client = TestClient(app)
    ws_runner = app.state.feishu_ws

    post_calls: list[tuple[str, dict]] = []
    patch_calls: list[tuple[str, dict]] = []

    def _fake_patch(_self_cli, url, *args, **kwargs):
        patch_calls.append((str(url), kwargs.get("json") or {}))
        resp = MagicMock()
        resp.raise_for_status.return_value = None
        resp.json.return_value = {"code": 0, "msg": "success"}
        return resp

    with patch("httpx.Client.post", _make_feishu_mock_post(post_calls, "om_card_1")), patch(
        "httpx.Client.patch", _fake_patch
    ):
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
        assert r_who is not None and r_who["ok"] is True and r_who.get("ai_chat") is True
        assert "OpsPilot" in r_who["reply"] and "未识别" not in r_who["reply"]

        r_alert = client.post(
            "/api/v1/alerts/webhook",
            json={
                "status": "firing",
                "alerts": [
                    {
                        "status": "firing",
                        "labels": {
                            "alertname": "ServiceProbeFailed",
                            "service": "order-api",
                            "container": "order-api",
                            "severity": "critical",
                        },
                        "fingerprint": "fp-btn-restart",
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
        assert restarted == []  # 安全红线：口语不直接越权重启
        buttons = r_ask_fix.get("action_buttons") or []
        assert len(buttons) == 2 and buttons[0]["value"]["op"] == "approve" and "confirm" in buttons[0]

        act_res = ws_runner.process_card_action(
            event_id="evt-btn-approve-1",
            action_value={"op": "approve", "rem_id": rem_id, "inc_id": inc_id},
            operator_open_id="ou_sre",
            open_message_id="om_card_1",
            open_chat_id="oc_ops_group_btn",
            run_async=False,
        )
        assert act_res["toast_type"] == "info"
        assert restarted == ["order-api"]
        assert app.state.db.get_remediation(rem_id)["status"] == "succeeded"
        assert app.state.db.get_incident(inc_id)["status"] == "resolved"
        assert any("/im/v1/messages/om_card_1" in u for u, _ in patch_calls)

        dup_click = ws_runner.process_card_action(
            event_id="evt-btn-approve-2",
            action_value={"op": "approve", "rem_id": rem_id, "inc_id": inc_id},
            operator_open_id="ou_sre",
            open_message_id="om_card_1",
            open_chat_id="oc_ops_group_btn",
            run_async=False,
        )
        assert "succeeded" in dup_click["toast_content"]

        r_alert2 = client.post(
            "/api/v1/alerts/webhook",
            json={
                "status": "firing",
                "alerts": [
                    {
                        "status": "firing",
                        "labels": {
                            "alertname": "ContainerOOMKilled",
                            "service": "order-api",
                            "container": "order-api",
                            "severity": "critical",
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
    """验证口语关闭自愈与清理历史记录均秒弹确认按钮卡片，点击后安全生效，纯咨询不误弹按钮。"""
    cfg = _base_cfg(
        tmp_path,
        "nl_buttons",
        auto_remediate_l1=True,
        feishu_app_id="cli_mock_app",
        feishu_app_secret="sec_mock_secret",
        feishu_chat_id="oc_ops_nl",
    )
    app = create_app(cfg, enable_reconciler=False)
    ws_runner = app.state.feishu_ws

    with patch("httpx.Client.post", _make_feishu_mock_post()):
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
        assert cfg.auto_remediate_l1 is True
        btns = r_off.get("action_buttons") or []
        assert len(btns) == 2 and btns[0]["value"] == {"op": "toggle_auto", "enabled": False}

        act_off = ws_runner.process_card_action(
            event_id="evt-c-1",
            action_value={"op": "toggle_auto", "enabled": False},
            operator_open_id="ou_sre",
            open_message_id="om_t_1",
            open_chat_id="oc_ops_nl",
        )
        assert act_off["toast_type"] == "success" and cfg.auto_remediate_l1 is False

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
        assert len(pbtns) == 2 and pbtns[0]["value"] == {"op": "prune", "days": 7}

        act_prune = ws_runner.process_card_action(
            event_id="evt-c-2",
            action_value={"op": "prune", "days": 7},
            operator_open_id="ou_sre",
            open_message_id="om_t_2",
            open_chat_id="oc_ops_nl",
        )
        assert act_prune["toast_type"] == "success" and act_prune["card"]["header"]["template"] == "green"

        act_cancel = ws_runner.process_card_action(
            event_id="evt-c-3",
            action_value={"op": "cancel", "label": "清理历史数据"},
            operator_open_id="ou_sre",
            open_message_id="om_t_3",
            open_chat_id="oc_ops_nl",
        )
        assert act_cancel["toast_type"] == "info" and act_cancel["card"]["header"]["template"] == "grey"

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


def test_empty_env_values_fall_back_safely(monkeypatch):
    """验证 .env 中各类配置留空（KEY=）时不会触发解析崩溃，且填 Key 后自动启用 llm 模式。"""
    for k in (
        "LLM_MODE",
        "LLM_BASE_URL",
        "LLM_MODEL",
        "LLM_API_KEY",
        "LLM_TIMEOUT_SECONDS",
        "LLM_TEMPERATURE",
        "AUTO_REMEDIATE_L1",
        "REMEDIATION_COOLDOWN_SECONDS",
        "MANAGED_CONTAINERS",
        "CHATOPS_PROVIDER",
    ):
        monkeypatch.setenv(k, "")

    cfg = Settings()
    assert cfg.llm_timeout_seconds == 45
    assert cfg.llm_temperature == 0.2
    assert cfg.auto_remediate_l1 is True
    assert cfg.remediation_cooldown_seconds == 300
    assert cfg.managed_containers == []
    assert cfg.effective_llm_mode == "mock"

    monkeypatch.setenv("LLM_API_KEY", "sk-unit-test-only")
    cfg2 = Settings()
    assert cfg2.effective_llm_mode == "llm"

    monkeypatch.setenv("LLM_MODE", "mock")
    cfg3 = Settings()
    assert cfg3.effective_llm_mode == "mock"


def test_auto_remediate_policy_persists_across_restart_and_metrics(tmp_path: Path):
    """验证 Grafana 面板/API 与 ChatOps 切换自动自愈开关会持久化到 SQLite，重启不丢失且同步 /metrics。"""
    cfg1 = _base_cfg(
        tmp_path,
        "policy_persist",
        auto_remediate_l1=True,
        managed_containers=["minishop-web", "minishop-backend"],
    )
    app1 = create_app(cfg1, enable_reconciler=False)
    client1 = TestClient(app1)

    assert "opspilot_auto_remediate_enabled 1.0" in client1.get("/metrics").text

    # 模拟 Grafana 面板开关关闭自动自愈
    r_off = client1.put(
        "/api/v1/policy",
        json={"auto_remediate_l1": False, "operator": "grafana-dashboard"},
    )
    assert r_off.status_code == 200
    assert r_off.json()["auto_remediate_l1"] is False
    assert r_off.json()["managed_containers"] == ["minishop-web", "minishop-backend"]
    assert "opspilot_auto_remediate_enabled 0.0" in client1.get("/metrics").text

    audits = client1.get("/api/v1/audit-logs?limit=5").json()["items"]
    assert any(a["actor"] == "grafana-dashboard" and a["event_type"] == "policy_updated" for a in audits)

    # 模拟容器重启：以默认 auto_remediate_l1=True 重新创建应用并挂载同一 SQLite
    cfg2 = _base_cfg(
        tmp_path,
        "policy_persist",
        auto_remediate_l1=True,
        managed_containers=["minishop-web", "minishop-backend"],
    )
    app2 = create_app(cfg2, enable_reconciler=False)
    client2 = TestClient(app2)
    assert client2.get("/api/v1/policy").json()["auto_remediate_l1"] is False
    assert "opspilot_auto_remediate_enabled 0.0" in client2.get("/metrics").text

    # 模拟飞书群聊重新开启自愈并验证持久化
    r_on = client2.post(
        "/api/v1/chatops/command",
        json={"text": "开启自愈", "operator": "feishu:ou_sre", "push_reply": False},
    )
    assert r_on.status_code == 200 and r_on.json()["ok"] is True
    assert app2.state.db.get_state("auto_remediate_l1") == "true"
    assert "opspilot_auto_remediate_enabled 1.0" in client2.get("/metrics").text


def test_api_admin_token_guards_write_endpoints(tmp_path: Path):
    """验证配置 API_ADMIN_TOKEN 后，读接口开放而全部写接口强制校验 X-OpsPilot-Token。"""
    cfg = _base_cfg(tmp_path, "admin_token", api_admin_token="secret-admin-2026")
    app = create_app(cfg, enable_reconciler=False)
    client = TestClient(app)

    r_get = client.get("/api/v1/policy")
    assert r_get.status_code == 200 and r_get.json()["admin_token_required"] is True

    # 无 Token 或错误 Token 拒绝
    assert client.put("/api/v1/policy", json={"auto_remediate_l1": False}).status_code == 403
    assert (
        client.put(
            "/api/v1/policy",
            json={"auto_remediate_l1": False},
            headers={"X-OpsPilot-Token": "wrong"},
        ).status_code
        == 403
    )
    assert client.post("/api/v1/maintenance/prune?days=7").status_code == 403
    assert client.post("/api/v1/knowledge-base/reload").status_code == 403

    # 正确 Token 放行
    ok_headers = {"X-OpsPilot-Token": "secret-admin-2026"}
    r_ok = client.put("/api/v1/policy", json={"auto_remediate_l1": False}, headers=ok_headers)
    assert r_ok.status_code == 200 and r_ok.json()["auto_remediate_l1"] is False
    assert client.post("/api/v1/maintenance/prune?days=7", headers=ok_headers).status_code == 200
    assert client.post("/api/v1/knowledge-base/reload", headers=ok_headers).status_code == 200


def test_llm_diagnosis_single_turn_with_parallel_prefetch(tmp_path: Path):
    """验证 LLM 模式会先并发预采集 L0 证据注入首轮 Prompt，实现 1 轮直出报告并保留完整 tool_traces。"""
    cfg = _base_cfg(
        tmp_path,
        "llm_prefetch",
        llm_mode="llm",
        llm_api_key="sk-mock-key",
        llm_model="mock-fast-llm",
    )
    app = create_app(cfg, enable_reconciler=False)
    fake_docker, _, _ = _make_fake_docker(running=False, status="exited")
    app.state.remediator._docker_client = fake_docker
    app.state.kb.reload()

    llm_calls: list[list[dict]] = []

    class _FakeResp:
        def __init__(self, content: str):
            msg = MagicMock()
            msg.tool_calls = None
            msg.content = content
            choice = MagicMock()
            choice.message = msg
            self.choices = [choice]

    class _FakeOpenAI:
        def __init__(self):
            self.chat = MagicMock()
            self.chat.completions = MagicMock()
            self.chat.completions.create.side_effect = self._create

        def _create(self, **kwargs):
            llm_calls.append(kwargs["messages"])
            return _FakeResp(
                json.dumps(
                    {
                        "summary": "order-api 容器已退出导致黑盒探活失败",
                        "root_cause": "基于并发预采集的 Docker 状态与 SOP，容器已停止运行",
                        "impact": "order-api 外部接口不可用",
                        "confidence": 0.93,
                        "evidence": ["Docker status=exited"],
                        "matched_sops": [],
                        "recommended_action": "restart_container",
                        "recommended_target": "order-api",
                        "risk_level": "L2",
                        "action_reason": "重启无状态容器恢复服务",
                        "manual_steps": ["复查容器退出日志"],
                    },
                    ensure_ascii=False,
                )
            )

    agent = app.state.db  # just ensure app created
    assert agent is not None
    # 通过 API 注入告警触发完整诊断链路，拦截 OpenAI 客户端
    with patch("app.agent.orchestrator.DiagnosticAgent._create_openai_client", return_value=_FakeOpenAI()):
        client = TestClient(app)
        r = client.post(
            "/api/v1/alerts/webhook",
            json={
                "status": "firing",
                "alerts": [
                    {
                        "status": "firing",
                        "labels": {
                            "alertname": "ServiceProbeFailed",
                            "service": "order-api",
                            "container": "order-api",
                            "severity": "critical",
                        },
                        "fingerprint": "fp-prefetch-1",
                    }
                ],
            },
        )
        assert r.status_code == 200
        inc_id = r.json()["created_incidents"][0]
        detail = client.get(f"/api/v1/incidents/{inc_id}").json()["incident"]

    assert len(llm_calls) == 1  # 并发预取证使 LLM 仅需 1 轮调用即产出报告
    user_prompt = llm_calls[0][1]["content"]
    assert "并发预采集的真实 L0 只读证据" in user_prompt
    assert "search_sop_knowledge" in user_prompt
    diag = detail["diagnosis"]
    assert diag["engine_mode"] == "llm"
    assert len(diag["tool_traces"]) == 4
    assert [t["tool"] for t in diag["tool_traces"]] == [
        "search_sop_knowledge",
        "get_container_status",
        "get_container_logs",
        "query_prometheus",
    ]
