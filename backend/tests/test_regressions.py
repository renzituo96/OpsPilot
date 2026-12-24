"""针对 E2E 实测缺陷 F-01 ~ F-10 的专项回归测试（离线 hermetic，不触外网）。"""
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_opspilot import (  # noqa: E402
    _attach_fake_docker,
    _base_cfg,
    _iso_utc,
    _llm_patch,
    _make_fake_docker,
    _ok_probe,
    _wait_done,
    _wait_until,
)
from app.core.deduplicator import AlertDeduplicator, normalize_service_and_container
from app.core.docker_watcher import DockerWatcher, extract_container_endpoints
from app.core.risk import assess_remediation_decision, classify_alert_level, is_self_container
from app.db.database import Database
from app.main import create_app
from app.models import AlertItem, DiagnosisReport


# ---------------- F-01 停机/重启/删除/自重启 ----------------

def test_f01_manual_stop_sigterm_nonzero_exit_is_planned_stop_not_crash():
    fake, *_ = _make_fake_docker({"py-svc": {"running": True, "status": "running", "networks": {}}})
    w = DockerWatcher(docker_client=fake, probe_grace_seconds=0)
    w._initialized = True

    assert w.process_event({"Type": "container", "Action": "kill", "Actor": {"Attributes": {"name": "py-svc", "signal": "15"}}}) == []
    # SIGTERM 后退出码为 137（Docker 实际常见表现），不得触发 ContainerCrashed
    assert w.process_event({"Type": "container", "Action": "die", "Actor": {"Attributes": {"name": "py-svc", "exitCode": "137"}}}) == []
    fake._specs["py-svc"].update(running=False, status="exited", exit_code=137, finished_at=_iso_utc(0))
    for _ in range(3):
        alerts = w.scan_once()
        assert not any(a.status == "firing" and a.labels.get("container") == "py-svc" for a in alerts)

    # 人工 start 后基线清除；随后真实崩溃 ExitCode=1 必须正常触发
    fake._specs["py-svc"].update(running=True, status="running", exit_code=0, started_at=_iso_utc(0))
    w.process_event({"Type": "container", "Action": "start", "Actor": {"Attributes": {"name": "py-svc"}}})
    assert "py-svc" not in w._manual_stop_ts
    crash = w.process_event({"Type": "container", "Action": "die", "Actor": {"Attributes": {"name": "py-svc", "exitCode": "1"}}})
    assert len(crash) == 1 and crash[0].labels["alertname"] == "ContainerCrashed"


def test_f01_untracked_preexisting_stopped_container_not_new_crash():
    # 容器早已停止（finished_at 在 10 分钟前），首次被巡检发现（如取消 managed:false）不应当作新崩溃
    fake, *_ = _make_fake_docker({
        "old-stopped": {"running": False, "status": "exited", "exit_code": 137, "finished_at": _iso_utc(-600)}
    })
    w = DockerWatcher(docker_client=fake, probe_grace_seconds=0)
    w._initialized = True
    alerts = w.scan_once()
    assert not any(a.status == "firing" for a in alerts)
    assert "old-stopped" in w._baseline_stopped


def test_f01_self_operation_window_suppresses_own_restart_die_events():
    fake, *_ = _make_fake_docker({"self-heal-app": {"running": True, "status": "running", "networks": {}}})
    w = DockerWatcher(docker_client=fake, probe_grace_seconds=0)
    w.mark_self_operation("self-heal-app", duration=60)
    assert w.process_event({"Type": "container", "Action": "kill", "Actor": {"Attributes": {"name": "self-heal-app", "signal": "15"}}}) == []
    assert w.process_event({"Type": "container", "Action": "die", "Actor": {"Attributes": {"name": "self-heal-app", "exitCode": "137"}}}) == []
    # 自愈操作期内的 SIGTERM 不应被记成“人工停机”导致后续真实崩溃漏报
    assert "self-heal-app" not in w._manual_stop_ts
    w.clear_self_operation("self-heal-app")
    assert len(w.process_event({"Type": "container", "Action": "die", "Actor": {"Attributes": {"name": "self-heal-app", "exitCode": "1"}}})) == 1


def test_f01_destroy_event_resolves_active_anomaly_and_pipeline_skips_deleted_container(tmp_path):
    app = create_app(_base_cfg(tmp_path, "del", api_admin_token="tok"), enable_reconciler=False)
    fake, *_ = _make_fake_docker({"gone-app": {"running": True, "status": "running"}})
    _attach_fake_docker(app, fake)
    w = app.state.docker_watcher
    w.process_event({"Type": "container", "Action": "oom", "Actor": {"Attributes": {"name": "gone-app"}}})
    assert any(k.startswith("gone-app:") for k in w._active_anomalies)
    resolved_events = w.process_event({"Type": "container", "Action": "destroy", "Actor": {"Attributes": {"name": "gone-app"}}})
    assert resolved_events and all(a.status == "resolved" for a in resolved_events)
    assert not any(k.startswith("gone-app:") for k in w._active_anomalies)

    # 容器已被删除（从 fake specs 中移除），超过宽限期的事件在流水线中直接静默关闭、不调用 LLM
    fake._specs.pop("gone-app", None)
    now = time.time()
    app.state.db.create_incident({
        "id": "INC-GONE-1", "service": "gone-app", "container": "gone-app", "title": "crash",
        "severity": "critical", "category": "availability", "alert_names": ["ContainerCrashed"],
        "fingerprints": ["fp-gone-1"], "created_at": now - 60, "updated_at": now - 60, "last_alert_at": now - 60,
    })
    with patch.object(app.state.agent, "diagnose") as m_diag:
        app.state.run_diagnosis_pipeline("INC-GONE-1", False)
        m_diag.assert_not_called()
    inc = app.state.db.get_incident("INC-GONE-1")
    assert inc["status"] == "resolved" and inc["resolution_source"] == "container-removed"

    # escalated 孤儿单由后台对账清理，且不发恢复骚扰卡
    sent = []
    app.state.notifier._post_json = lambda *a, **k: sent.append(1) or True
    app.state.db.create_incident({
        "id": "INC-GONE-2", "service": "gone-app-2", "container": "gone-app-2", "title": "crash",
        "severity": "critical", "category": "availability", "alert_names": ["ContainerCrashed"],
        "fingerprints": ["fp-gone-2"], "created_at": now - 120, "updated_at": now - 60, "last_alert_at": now - 60,
    })
    app.state.db.update_incident("INC-GONE-2", status="escalated", alert_level="P1", escalated_at=now - 60)
    closed = app.state.remediator.reconcile_deleted_containers(min_quiet_seconds=20)
    assert "INC-GONE-2" in closed and not sent


# ---------------- F-02 Webhook 鉴权与保护对象过滤 ----------------

def test_f02_webhook_requires_token_supports_bearer_and_filters_unmanaged(tmp_path):
    app = create_app(_base_cfg(tmp_path, "wauth", api_admin_token="sec-token"), enable_reconciler=False)
    yml = Path(app.state.cfg.services_config_file)
    yml.write_text("services:\n  - name: ignored-svc\n    managed: false\n", encoding="utf-8")
    fake, *_ = _make_fake_docker({
        "real-svc": {"running": False, "status": "exited", "exit_code": 1},
        "ignored-svc": {"running": False, "status": "exited", "exit_code": 1},
    })
    _attach_fake_docker(app, fake)
    client = TestClient(app)
    body = lambda svc: {"alerts": [{"status": "firing", "labels": {"alertname": "ContainerCrashed", "service": svc, "container": svc, "severity": "critical"}}]}

    assert client.post("/api/v1/alerts/webhook", json=body("real-svc")).status_code == 403
    assert client.post("/api/v1/alerts/webhook", headers={"X-OpsPilot-Token": "bad"}, json=body("real-svc")).status_code == 403

    with _llm_patch(app, recommended_action="manual_escalation", failure_class="crash", confidence=0.8):
        # managed:false 目标在入口被拦截，不建单
        r_ign = client.post("/api/v1/alerts/webhook", headers={"X-OpsPilot-Token": "sec-token"}, json=body("ignored-svc"))
        assert r_ign.status_code == 200 and r_ign.json()["status"] == "ignored"

        # Bearer Token 与 X-OpsPilot-Token 均可通过鉴权
        r_b = client.post("/api/v1/alerts/webhook", headers={"Authorization": "Bearer sec-token"}, json=body("real-svc"))
        assert r_b.status_code == 200 and len(r_b.json()["created_incidents"]) == 1
        _wait_done(app.state.db, r_b.json()["created_incidents"])


# ---------------- F-03 静默解除补报 ----------------

def test_f03_unsilence_replays_still_failing_fault_and_drops_recovered(tmp_path):
    cfg = _base_cfg(tmp_path, "unsil", api_admin_token="tok")
    app = create_app(cfg, enable_reconciler=False)
    fake, restarted, started, _ = _make_fake_docker({
        "svc-still-down": {"running": False, "status": "exited", "exit_code": 1},
        "svc-recovered": {"running": False, "status": "exited", "exit_code": 1},
    })
    _attach_fake_docker(app, fake)
    client = TestClient(app)

    # 对两个服务分别开 5 分钟静默
    for svc in ("svc-still-down", "svc-recovered"):
        r = client.post("/api/v1/silences", headers={"X-OpsPilot-Token": "tok"}, json={"service": svc, "duration_minutes": 5})
        assert r.status_code == 200

    # 注入静默告警：Watcher 已把异常记入 _active_anomalies（这正是旧版解除后吞告警的根因）
    for svc in ("svc-still-down", "svc-recovered"):
        a = AlertItem(status="firing", labels={"alertname": "ContainerCrashed", "service": svc, "container": svc, "severity": "critical", "category": "availability"})
        app.state.docker_watcher._active_anomalies[f"{svc}:ContainerCrashed"] = {"container": svc, "alertname": "ContainerCrashed", "category": "availability", "severity": "critical"}
        res = app.state.deduplicator.process_alerts([a])
        assert res.silenced_count == 1 and not res.created_incidents

    # svc-recovered 在静默期内恢复 -> 清理补报缓存，解除后不得误报
    rec_alert = AlertItem(status="resolved", labels={"alertname": "ContainerCrashed", "service": "svc-recovered", "container": "svc-recovered", "severity": "critical"})
    app.state.deduplicator.process_alerts([rec_alert])

    # 取消两个服务的静默
    for s in client.get("/api/v1/silences?active_only=true").json()["items"]:
        client.delete(f"/api/v1/silences/{s['id']}", headers={"X-OpsPilot-Token": "tok"})

    # 将 svc-still-down 保持在退出态，触发解除对账（在补丁上下文内等待后台诊断全部完成，杜绝外网泄露）
    with _llm_patch(app, recommended_action="manual_escalation", failure_class="low_confidence", confidence=0.6):
        app.state.reconcile_unsilenced_faults()
        all_ids = [i["id"] for i in app.state.db.list_incidents()]
        _wait_done(app.state.db, all_ids, timeout=6.0)
        _wait_until(lambda: all(i["status"] != "diagnosing" for i in app.state.db.list_incidents()))

    incidents = [i for i in app.state.db.list_incidents() if i["service"] == "svc-still-down"]
    assert len(incidents) == 1, f"解除静默后未恢复的故障必须补报: {incidents}"
    incidents_rec = [i for i in app.state.db.list_incidents() if i["service"] == "svc-recovered"]
    assert incidents_rec == [], f"已在静默期恢复的服务不得误报: {incidents_rec}"


# ---------------- F-04 非标端口 HTTP 探活与 TCP 协议兜底 ----------------

def test_f04_nonstandard_port_http_500_detected_and_tcp_protocol_kept_safe(tmp_path):
    attrs = {
        "Config": {"Labels": {}, "ExposedPorts": {"18080/tcp": {}}},
        "NetworkSettings": {"Networks": {"biz-net": {"IPAddress": "172.30.0.5"}}, "Ports": {"18080/tcp": None}},
    }
    eps = extract_container_endpoints(attrs, tier="stateless", probe_url="", probe_port=18080)
    assert eps[0]["scheme"] == "http" and eps[0]["http_fallback_tcp"] is True

    yml = tmp_path / "ports.yaml"
    yml.write_text("services:\n  - name: web-18080\n    tier: stateless\n    probe_port: 18080\n", encoding="utf-8")
    app = create_app(_base_cfg(tmp_path, "p18080", services_config_file=yml, probe_grace_seconds=0), enable_reconciler=False)
    fake, *_ = _make_fake_docker({
        "web-18080": {"running": True, "status": "running", "started_at": _iso_utc(-300), "exposed_ports": {"18080/tcp": {}}, "networks": {"biz-net": {"IPAddress": "172.30.0.5"}}},
        "raw-tcp": {"running": True, "status": "running", "started_at": _iso_utc(-300), "exposed_ports": {"19000/tcp": {}}, "networks": {"biz-net": {"IPAddress": "172.30.0.6"}}},
    })
    _attach_fake_docker(app, fake)
    w = app.state.docker_watcher

    def fake_probe(*, host, port, scheme="tcp", path="/", timeout=2.5, http_fallback_tcp=False):
        assert scheme == "http" and http_fallback_tcp is True  # 无状态端口全部走 HTTP 优先 + TCP 兜底
        if int(port) == 18080:
            return {"ok": False, "protocol": "http", "target": f"http://{host}:{port}{path}", "status_code": 500, "latency_ms": 3, "error": "HTTP 500"}
        # 裸 TCP 服务：非超时协议异常走 TCP 兜底成功
        return {"ok": True, "protocol": "tcp-fallback", "target": f"tcp://{host}:{port}", "status_code": None, "latency_ms": 1, "error": "", "note": "TCP alive"}

    with patch("app.core.docker_watcher.probe_endpoint", side_effect=fake_probe), \
         patch("app.core.discovery.get_self_network_context", return_value=({"biz-net"}, "172.30.0.1")):
        w._initialized = True
        w.scan_once()
        a2 = w.scan_once()

    assert any(a.labels.get("container") == "web-18080" and a.labels["alertname"] == "ContainerHttp5xx" and a.status == "firing" for a in a2)
    assert not any(a.labels.get("container") == "raw-tcp" and a.status == "firing" for a in a2)

    # FileSD 分流：确认 HTTP 18080 进入 http 目标，裸 TCP 19000 保持 tcp 目标（不产生 Blackbox HTTP 假告警）
    app.state.discovery.discover_and_sync(probe=False, attach_networks=False)
    import json
    http_f = json.loads((Path(app.state.cfg.targets_dir) / "targets_http.json").read_text())
    tcp_f = json.loads((Path(app.state.cfg.targets_dir) / "targets_tcp.json").read_text())
    http_urls = [u for g in http_f for u in g["targets"]]
    tcp_urls = [u for g in tcp_f for u in g["targets"]]
    assert any("172.30.0.5:18080" in u for u in http_urls)
    assert "172.30.0.6:19000" in tcp_urls and not any("19000" in u for u in http_urls)


# ---------------- F-06 外部 HTTP 服务根因与归一化 ----------------

def test_f06_external_service_keeps_container_empty_and_avoids_docker_404_tools(tmp_path):
    svc, cont, _ = normalize_service_and_container({"service": "partner-api", "external": "true"})
    assert svc == "partner-api" and cont == ""

    yml = tmp_path / "ext.yaml"
    yml.write_text("services:\n  - name: partner-api\n    probe_url: http://partner.example.internal:9000/health\n    owner: 外部组\n", encoding="utf-8")
    app = create_app(_base_cfg(tmp_path, "extf", services_config_file=yml), enable_reconciler=False)
    fake, *_ = _make_fake_docker({})
    _attach_fake_docker(app, fake)

    app.state.discovery.discover_and_sync(probe=False, attach_networks=False)
    ext_alert = AlertItem(status="firing", labels={"alertname": "ServiceProbeFailed", "service": "partner-api", "severity": "critical", "category": "availability", "external": "true"})
    res = app.state.deduplicator.process_alerts([ext_alert])
    assert len(res.created_incidents) == 1
    inc = app.state.db.get_incident(res.created_incidents[0])
    assert inc["container"] == ""
    inc["external"] = True
    inc["external_probe_url"] = "http://partner.example.internal:9000/health"

    called_tools = []

    def fake_exec_tool(name, args):
        called_tools.append((name, args))
        if name == "probe_service":
            return ({"ok": False, "status_code": 503, "protocol": "http", "target": args["target"], "error": "HTTP 服务端异常状态码 503"}, 5)
        return ({"ok": True}, 2)

    with patch.object(app.state.toolset, "execute_tool", side_effect=fake_exec_tool), \
         patch.object(app.state.toolset, "get_host_correlation_snapshot", return_value={"down_stateful_services": []}):
        traces, _, bundle = app.state.agent._collect_prefetched_evidence(inc)

    tool_names = [t for t, _ in called_tools]
    assert "get_container_status" not in tool_names and "get_container_logs" not in tool_names and "get_container_metrics" not in tool_names
    assert ("probe_service", {"target": "http://partner.example.internal:9000/health"}) in called_tools
    assert bundle["flags"]["is_external"] is True

    rep = DiagnosisReport(summary="外部503", root_cause="r", impact="i", confidence=0.95, recommended_action="manual_escalation", failure_class="upstream")
    decision = assess_remediation_decision(incident=inc, report=rep, container_info=None)
    assert decision.decision == "escalate" and decision.failure_class == "external_service"


# ---------------- F-08 分级、通知去重与 escalated 重评 ----------------

def test_f08_secondary_futile_check_syncs_report_level_to_p2(tmp_path):
    app = create_app(_base_cfg(tmp_path, "hardp2", feishu_webhook="https://open.feishu.cn/test-hook"), enable_reconciler=False)
    fake, restarted, started, _ = _make_fake_docker({
        "hard-svc": {"running": False, "status": "exited", "exit_code": 1, "logs": b"Traceback...\nSyntaxError: invalid syntax\n"}
    })
    _attach_fake_docker(app, fake)
    now = time.time()
    app.state.db.create_incident({
        "id": "INC-HARD-P2", "service": "hard-svc", "container": "hard-svc", "title": "crash",
        "severity": "critical", "category": "availability", "tier": "stateless", "alert_names": ["ContainerCrashed"],
        "fingerprints": ["fp-hard-p2"], "created_at": now, "updated_at": now, "last_alert_at": now,
    })
    sent_titles = []
    app.state.notifier._post_json = lambda url, payload, ch: sent_titles.append(payload["card"]["header"]["title"]["content"]) or True
    # LLM 误判 hang_or_5xx 建议重启，但二次原始日志复核应纠正为 hard_error 并发 P2 橙卡
    rep = DiagnosisReport(summary="疑似假死", root_cause="r", impact="i", confidence=0.9, recommended_action="restart_container", failure_class="hang_or_5xx")
    app.state.remediator.handle_diagnosis(app.state.db.get_incident("INC-HARD-P2"), rep)
    inc = app.state.db.get_incident("INC-HARD-P2")
    assert inc["status"] == "escalated" and inc["alert_level"] == "P2"
    assert restarted == [] and started == []
    assert sent_titles and any("P2" in t for t in sent_titles) and not any("P1" in t for t in sent_titles)


def test_f08_self_heal_failed_after_p1_still_notifies_but_duplicates_and_downgrades_suppressed(tmp_path):
    app = create_app(_base_cfg(tmp_path, "ndedup", feishu_webhook="https://open.feishu.cn/test-hook"), enable_reconciler=False)
    fake, *_ = _make_fake_docker({"svc-n": {"running": True, "status": "running"}})
    _attach_fake_docker(app, fake)
    now = time.time()
    app.state.db.create_incident({
        "id": "INC-N-1", "service": "svc-n", "container": "svc-n", "title": "t",
        "severity": "critical", "category": "availability", "tier": "stateless", "alert_names": ["ContainerCrashed"],
        "fingerprints": ["fp-n1"], "created_at": now, "updated_at": now, "last_alert_at": now,
    })
    titles = []
    app.state.notifier._post_json = lambda url, payload, ch: titles.append(payload["card"]["header"]["title"]["content"]) or True

    # 第一次：普通高危升级 P1 -> 发 1 张
    r1 = DiagnosisReport(summary="低置信度", root_cause="r", impact="i", confidence=0.5, recommended_action="manual_escalation", failure_class="low_confidence")
    app.state.remediator.handle_diagnosis(app.state.db.get_incident("INC-N-1"), r1)
    assert len(titles) == 1

    # 第二次：同 kind 同级重复 -> 不重复推
    app.state.remediator.handle_diagnosis(app.state.db.get_incident("INC-N-1"), r1)
    assert len(titles) == 1

    # 第三次：转为自愈失败 self_heal_failed（新通知类别，虽同为 P1）-> 必须推送一次自愈失败升级卡！
    app.state.remediator._escalate(
        inc_id="INC-N-1", report=DiagnosisReport(summary="自愈失败", root_cause="r", impact="i", failure_class="hang_or_5xx"),
        reason="复检未通过", kind="self_heal_failed",
    )
    assert len(titles) == 2 and "自愈失败" in titles[-1]

    # 第四次：降级 P2 hard_error -> 抑制降级通知
    r4 = DiagnosisReport(summary="硬错", root_cause="r", impact="i", confidence=0.9, recommended_action="manual_escalation", failure_class="hard_error")
    app.state.remediator.handle_diagnosis(app.state.db.get_incident("INC-N-1"), r4)
    assert len(titles) == 2


def test_f08_escalated_incident_reactivates_on_new_critical_signal_type(tmp_path):
    cfg = _base_cfg(tmp_path, "react")
    db = Database(tmp_path / "react.db")
    dedup = AlertDeduplicator(db, cfg)
    now = time.time()
    db.create_incident({
        "id": "INC-R-1", "service": "web-r", "container": "web-r", "title": "t", "status": "escalated",
        "severity": "critical", "category": "availability", "alert_level": "P1", "diagnosed_at": now - 40,
        "alert_names": ["ContainerCrashed"], "fingerprints": ["fp-r1"], "created_at": now - 60, "updated_at": now - 40, "last_alert_at": now - 40,
    })
    # 同类型旧告警收敛不触发重评
    same = AlertItem(status="firing", labels={"alertname": "ContainerCrashed", "service": "web-r", "container": "web-r", "severity": "critical", "category": "availability"})
    assert dedup.process_alerts([same]).converged_incidents == []
    assert db.get_incident("INC-R-1")["status"] == "escalated"

    # 新类型 critical Http5xx 信号收敛进来 -> 重新激活为 open 以重新评估自愈
    new_sig = AlertItem(status="firing", labels={"alertname": "ContainerHttp5xx", "service": "web-r", "container": "web-r", "severity": "critical", "category": "http_5xx"})
    res = dedup.process_alerts([new_sig])
    assert res.converged_incidents == ["INC-R-1"]
    assert db.get_incident("INC-R-1")["status"] == "open"


# ---------------- F-09 dry_run 安全重诊断 ----------------

def test_f09_diagnose_dry_run_does_not_execute_actions(tmp_path):
    app = create_app(_base_cfg(tmp_path, "dry", api_admin_token="tok"), enable_reconciler=False)
    fake, restarted, started, _ = _make_fake_docker({"dry-svc": {"running": False, "status": "exited", "exit_code": 1}})
    _attach_fake_docker(app, fake)
    now = time.time()
    app.state.db.create_incident({
        "id": "INC-DRY-1", "service": "dry-svc", "container": "dry-svc", "title": "t", "status": "escalated",
        "severity": "critical", "category": "availability", "alert_names": ["ContainerCrashed"],
        "fingerprints": ["fp-dry"], "created_at": now, "updated_at": now, "last_alert_at": now,
    })
    client = TestClient(app)
    rep = DiagnosisReport(summary="建议重启", root_cause="r", impact="i", confidence=0.95, recommended_action="restart_container", failure_class="crash")
    with patch.object(app.state.agent, "diagnose", return_value=rep), \
         patch.object(app.state.remediator, "handle_diagnosis") as m_handle:
        r = client.post("/api/v1/incidents/INC-DRY-1/diagnose?dry_run=true", headers={"X-OpsPilot-Token": "tok"})
        assert r.status_code == 200 and r.json()["status"] == "dry_run"
        m_handle.assert_not_called()
    assert restarted == [] and started == []
    assert app.state.db.get_incident("INC-DRY-1")["diagnosis"]["summary"] == "建议重启"


# ---------------- F-10 网络回收、自保护精确匹配与批量查询 ----------------

def test_f10_network_auto_disconnect_and_bridge_skip_and_exact_self_protection(tmp_path, monkeypatch):
    import socket
    from app.core.discovery import ServiceDiscovery

    cfg = _base_cfg(tmp_path, "netrec", docker_auto_join_networks=True)
    db = Database(tmp_path / "netrec.db")
    disc = ServiceDiscovery(cfg, db)
    fake, *_ = _make_fake_docker({
        "opspilot-backend": {"id": "self-cid-1", "running": True, "networks": {"opspilot_opspilot-net": {"NetworkID": "net-opspilot-1", "IPAddress": "172.18.0.4"}}},
        "biz-net-app": {"running": True, "networks": {"biz-net": {"NetworkID": "net-biz-1", "IPAddress": "172.20.0.9"}, "bridge": {"NetworkID": "net-bridge", "IPAddress": "172.17.0.9"}}},
    })
    monkeypatch.setattr(socket, "gethostname", lambda: "opspilot-backend")
    disc._docker_client = fake

    disc.ensure_network_access(fake, fake.containers.list(all=True))
    assert ("net-biz-1", "self-cid-1") in fake._network_connects
    # 默认 docker0 bridge 不接入
    assert not any(nc[0] == "net-bridge" for nc in fake._network_connects)

    # 给 fake network 类挂上 disconnect 记录器，模拟业务容器删除后自动解绑
    disconnects = []
    fake_net_inst = fake.networks.get("net-biz-1")
    monkeypatch.setattr(type(fake_net_inst), "disconnect", lambda self, cid, force=True: disconnects.append((self.key, cid)), raising=False)
    fake._specs.pop("biz-net-app")

    disc.ensure_network_access(fake, fake.containers.list(all=True))
    assert any(cid == "self-cid-1" and net in ("net-biz-1", "biz-net") for net, cid in disconnects)

    assert is_self_container("opspilot-backend") is True
    assert is_self_container("opspilot-order-biz") is False


def test_f10_batch_remediations_and_clean_stop_level(tmp_path):
    db = Database(tmp_path / "batch.db")
    for idx in range(5):
        iid = f"INC-B-{idx}"
        db.create_incident({"id": iid, "service": "s", "container": f"c{idx}", "title": "t", "created_at": time.time(), "updated_at": time.time()})
        for j in range(5):
            db.create_remediation({"incident_id": iid, "action": "manual_escalation", "target": f"c{idx}", "status": "escalated", "created_at": time.time() + idx * 0.01 + j * 0.001})
    batch = db.list_remediations_batch(["INC-B-0", "INC-B-2", "INC-B-4"], per_incident_limit=3)
    assert set(batch.keys()) == {"INC-B-0", "INC-B-2", "INC-B-4"}
    for iid, rows in batch.items():
        assert len(rows) == 3 and all(r["incident_id"] == iid for r in rows)

    assert classify_alert_level({"severity": "critical", "category": "availability", "alert_names": ["ServiceProbeFailed"], "tier": "stateless"}, DiagnosisReport(summary="s", root_cause="r", impact="i", failure_class="clean_stop")) == "P3"


def test_f08_circuit_breaker_kind_notified_once_and_repeats_suppressed(tmp_path):
    app = create_app(_base_cfg(tmp_path, "cbk", feishu_webhook="https://open.feishu.cn/test-hook"), enable_reconciler=False)
    fake, *_ = _make_fake_docker({"cb-svc": {"running": True, "status": "running"}})
    _attach_fake_docker(app, fake)
    now = time.time()
    app.state.db.create_incident({
        "id": "INC-CB-K", "service": "cb-svc", "container": "cb-svc", "title": "t",
        "severity": "critical", "category": "availability", "tier": "stateless", "alert_names": ["ContainerHttp5xx"],
        "fingerprints": ["fp-cbk"], "created_at": now, "updated_at": now, "last_alert_at": now,
    })
    titles = []
    app.state.notifier._post_json = lambda url, payload, ch: titles.append(payload["card"]["header"]["title"]["content"]) or True
    rep = DiagnosisReport(summary="重启", root_cause="r", impact="i", confidence=0.9, recommended_action="restart_container", failure_class="hang_or_5xx")

    # 先触发一次 self_heal_failed P1，再连续两次触发 circuit_breaker（冷却期保护）：
    # circuit_breaker 首次独立发一张专属标题卡，第二次必须被去重抑制（修复前因 kind 映射错位连发两张普通紧急卡）
    app.state.remediator._escalate(inc_id="INC-CB-K", report=rep, reason="复检失败", kind="self_heal_failed", failure_detail="500")
    app.state.remediator._escalate(inc_id="INC-CB-K", report=rep, reason="触发冷却期保护：300s 内已重启", kind="circuit_breaker")
    app.state.remediator._escalate(inc_id="INC-CB-K", report=rep, reason="触发冷却期保护：剩余冷却 180s", kind="circuit_breaker")

    assert len(titles) == 2, titles
    assert "AI 自愈失败升级" in titles[0] and "自愈冷却/熔断保护" in titles[1]
