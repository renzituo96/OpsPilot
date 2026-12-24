import json
import socket
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

from app.agent.rag import SOPKnowledgeBase
from app.agent.tools import redact_sensitive
from app.config import Settings
from app.core.deduplicator import compute_fingerprint
from app.core.docker_watcher import DockerWatcher, probe_endpoint
from app.core.risk import (
    DECISION_AUTO,
    DECISION_ESCALATE,
    assess_remediation_decision,
    classify_container_tier,
    is_stateful_service,
)
from app.db.database import Database
from app.main import create_app
from app.models import DiagnosisReport
from app.notify import Notifier, feishu_sign


def _iso_utc(delta_seconds: float = 0.0) -> str:
    dt = datetime.now(timezone.utc) + timedelta(seconds=delta_seconds)
    return dt.isoformat().replace("+00:00", "Z")


def _make_fake_docker(containers_spec: dict[str, dict] | None = None):
    specs: dict[str, dict] = {}
    for name, raw in (containers_spec or {"order-api": {}}).items():
        running = raw.get("running", False)
        specs[name] = {
            "id": raw.get("id", f"cid_{name}_1234567890abcdef"),
            "image": raw.get("image", f"registry.local/{name}:v1"),
            "running": running,
            "status": raw.get("status", "running" if running else "exited"),
            "oom_killed": raw.get("oom_killed", False),
            "exit_code": raw.get("exit_code", 0 if running else 1),
            "health": raw.get("health", ""),
            "started_at": raw.get("started_at", _iso_utc(-120)),
            "finished_at": raw.get("finished_at", _iso_utc(-10) if not running else "0001-01-01T00:00:00Z"),
            "restart_count": raw.get("restart_count", 0),
            "exposed_ports": raw.get("exposed_ports", {}),
            "port_bindings": raw.get("port_bindings", {}),
            "networks": raw.get("networks", {}),
            "network_mode": raw.get("network_mode", "bridge"),
            "labels": raw.get("labels", {}),
            "logs": raw.get("logs", b"INFO app started\n"),
            "restart_logs": raw.get("restart_logs"),  # 重启后切换的日志（模拟启动即报硬错）
            "break_after_restart": raw.get("break_after_restart", False),
            "log_calls": [],
        }

    restarted: list[str] = []
    started: list[str] = []
    prune_calls: list[tuple] = []
    network_connects: list[tuple[str, str]] = []
    networks_cfg = {
        "net-opspilot-1": {"name": "opspilot_opspilot-net", "driver": "bridge"},
        "net-biz-1": {"name": "biz-net", "driver": "bridge"},
        "net-host": {"name": "host", "driver": "host"},
    }

    class _FakeContainer:
        def __init__(self, name: str):
            self.name = name

        @property
        def id(self):
            return specs[self.name]["id"]

        @property
        def image(self):
            return SimpleNamespace(tags=[specs[self.name]["image"]])

        @property
        def status(self):
            return specs[self.name]["status"]

        @property
        def attrs(self):
            st = specs[self.name]
            ports = dict(st["port_bindings"])
            for k in st["exposed_ports"]:
                ports.setdefault(k, None)
            return {
                "Id": st["id"],
                "Name": f"/{self.name}",
                "Config": {
                    "Image": st["image"],
                    "Labels": st["labels"],
                    "ExposedPorts": st["exposed_ports"],
                },
                "NetworkSettings": {
                    "Networks": st["networks"],
                    "Ports": ports,
                },
                "State": {
                    "Status": st["status"],
                    "Running": st["running"],
                    "OOMKilled": st["oom_killed"],
                    "ExitCode": st["exit_code"],
                    "StartedAt": st["started_at"],
                    "FinishedAt": st["finished_at"],
                    "Health": {"Status": st["health"]} if st["health"] else {},
                },
                "RestartCount": st["restart_count"],
                "HostConfig": {"Memory": 256 * 1024 * 1024, "NetworkMode": st["network_mode"]},
            }

        def reload(self):
            pass

        def _after_start(self):
            st = specs[self.name]
            st["running"] = True
            st["status"] = "running"
            st["oom_killed"] = False
            st["exit_code"] = 0
            st["started_at"] = _iso_utc(0)
            if st["health"]:
                st["health"] = "healthy" if not st["break_after_restart"] else "unhealthy"
            if st["restart_logs"] is not None:
                st["logs"] = st["restart_logs"]
            if st["break_after_restart"]:
                st["running"] = False
                st["status"] = "exited"
                st["exit_code"] = 1

        def restart(self, timeout=10):
            restarted.append(self.name)
            specs[self.name]["restart_count"] += 1
            self._after_start()

        def start(self):
            started.append(self.name)
            self._after_start()

        def logs(self, tail=40, timestamps=False, since=None, **kwargs):
            st = specs[self.name]
            st["log_calls"].append({"tail": tail, "timestamps": timestamps, "since": since})
            raw = st["logs"]
            text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
            lines = text.splitlines()
            out = []
            for i, ln in enumerate(lines):
                if timestamps:
                    ts = (datetime.now(timezone.utc) + timedelta(seconds=i * 0.001)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                    out.append(f"{ts} {ln}")
                else:
                    out.append(ln)
            use = out if tail in ("all", None) else out[-int(tail):]
            return "\n".join(use).encode("utf-8")

        def stats(self, stream=False):
            return {
                "cpu_stats": {
                    "cpu_usage": {"total_usage": 200_000_000, "percpu_usage": [100_000_000, 100_000_000]},
                    "system_cpu_usage": 1_000_000_000,
                    "online_cpus": 2,
                },
                "precpu_stats": {"cpu_usage": {"total_usage": 100_000_000}, "system_cpu_usage": 500_000_000},
                "memory_stats": {"usage": 128 * 1024 * 1024, "limit": 256 * 1024 * 1024},
                "pids_stats": {"current": 14},
            }

    class _FakeContainers:
        def get(self, name: str):
            if name not in specs:
                raise RuntimeError(f"404 Client Error: No such container: {name}")
            return _FakeContainer(name)

        def list(self, all: bool = True):
            return [_FakeContainer(n) for n, st in specs.items() if all or st["running"]]

    class _FakeImages:
        def prune(self, filters=None):
            prune_calls.append(("images.prune", filters))
            return {"SpaceReclaimed": 150 * 1024 * 1024}

    class _FakeApi:
        def prune_builds(self):
            prune_calls.append(("api.prune_builds", None))
            return {"SpaceReclaimed": 50 * 1024 * 1024}

    class _FakeNetwork:
        def __init__(self, key):
            self.key = key
            self.id = key if key in networks_cfg else key
            self.attrs = {"Driver": networks_cfg.get(key, {}).get("driver", "bridge"), "Name": networks_cfg.get(key, {}).get("name", key)}

        def reload(self):
            pass

        def connect(self, target):
            network_connects.append((self.key, target))

    class _FakeNetworks:
        def get(self, key):
            return _FakeNetwork(key)

    class _FakeDockerClient:
        containers = _FakeContainers()
        images = _FakeImages()
        api = _FakeApi()
        networks = _FakeNetworks()
        _prune_calls = prune_calls
        _network_connects = network_connects
        _specs = specs

    return _FakeDockerClient(), restarted, started, specs


def _attach_fake_docker(app, fake_docker):
    app.state.toolset._docker_client = fake_docker
    app.state.remediator._docker_client = fake_docker
    app.state.docker_watcher._docker_client = fake_docker
    app.state.discovery._docker_client = fake_docker
    # 离线测试打桩 Prometheus 查询，避免向 127.0.0.1:19999 发起真实连接产生超时
    app.state.toolset.query_prometheus = lambda promql: {"ok": False, "promql": promql, "error": "offline-test", "series": []}


def _kb_dir() -> Path:
    import os
    env_kb = os.environ.get("KNOWLEDGE_BASE_DIR")
    if env_kb and Path(env_kb).exists():
        return Path(env_kb)
    for cand in (Path(__file__).resolve().parents[2] / "knowledge_base", Path(__file__).resolve().parents[1] / "knowledge_base"):
        if cand.exists():
            return cand
    return Path(__file__).resolve().parents[2] / "knowledge_base"


def _fake_llm_client(payload: dict):
    """构造离线假 OpenAI 客户端：第一轮即返回指定 JSON（无 tool_calls），验证单轮直接采用逻辑。"""
    client = MagicMock()
    comp = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(payload, ensure_ascii=False), tool_calls=None))],
        usage=SimpleNamespace(prompt_tokens=120, completion_tokens=80),
    )
    client.chat.completions.create.return_value = comp
    return client


def _llm_patch(app, **overrides):
    payload = {
        "summary": "无状态业务异常",
        "root_cause": "容器进程异常，未发现上游依赖宕机与代码配置硬错",
        "impact": "业务接口短暂受影响",
        "confidence": 0.9,
        "evidence": ["probe/container state abnormal"],
        "recommended_action": "restart_container",
        "failure_class": "crash",
        "action_reason": "符合无状态自动重启条件",
        "manual_steps": ["docker logs --tail 100"],
    }
    payload.update(overrides)
    return patch.object(app.state.agent, "_create_openai_client", return_value=_fake_llm_client(payload))


def _base_cfg(tmp_path: Path, name: str, **overrides) -> Settings:
    kb_dir = _kb_dir()
    defaults = dict(
        llm_api_key="sk-test-offline",
        database_path=tmp_path / f"{name}.db",
        knowledge_base_dir=kb_dir,
        prometheus_url="http://127.0.0.1:19999",
        targets_dir=tmp_path / f"{name}-targets",
        services_config_file=tmp_path / f"{name}-services.yaml",
        auto_remediate_enabled=True,
        docker_watch_enabled=True,
        docker_events_enabled=True,
        docker_auto_join_networks=False,
        post_check_delay_seconds=0,
        post_check_retries=0,
        probe_grace_seconds=0,
        feishu_webhook="",
        feishu_webhook_secret="",
        dingtalk_webhook="",
        wecom_webhook="",
        generic_webhook="",
    )
    defaults.update(overrides)
    return Settings(**defaults)


def _ok_probe(url="http://172.18.0.10:8080/", status=200):
    return {"ok": status < 500, "protocol": "http", "target": url, "status_code": status, "latency_ms": 8, "error": "" if status < 500 else f"HTTP {status}"}


def _wait_until(pred, timeout=4.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return True
        time.sleep(0.02)
    return bool(pred())


def _wait_done(db, ids, timeout=6.0):
    deadline = time.time() + timeout
    ids = list(ids or [])
    while time.time() < deadline:
        rows = [db.get_incident(i) for i in ids]
        if rows and all(r and r["status"] not in ("open", "diagnosing", "remediating") for r in rows):
            return rows
        time.sleep(0.03)
    return [db.get_incident(i) for i in ids]


# ==================== 1. 架构精简与依赖清理 ====================

def test_chatops_and_approval_fully_removed(tmp_path: Path):
    import importlib.util

    app = create_app(_base_cfg(tmp_path, "clean_routes"), enable_reconciler=False)
    paths = [getattr(r, "path", "") for r in app.routes]
    assert not any("/chatops" in p or "/approve" in p or "/reject" in p for p in paths)
    assert "/api/v1/alerts/webhook" in paths
    assert "/api/v1/services" in paths and "/api/v1/silences" in paths

    for mod in ("app.notify.router", "app.notify.feishu_ws", "app.notify.feishu_cards", "app.notify.auth"):
        assert importlib.util.find_spec(mod) is None

    req_txt = (Path(__file__).resolve().parents[1] / "requirements.txt").read_text(encoding="utf-8")
    assert "lark-oapi" not in req_txt
    assert not hasattr(app.state.agent, "chat_answer")
    assert not hasattr(app.state.toolset, "chat_tool_schemas")
    schemas_txt = json.dumps(app.state.toolset.openai_tool_schemas(), ensure_ascii=False)
    assert "request_" not in schemas_txt


def test_rag_sop_matching_and_auto_watcher(tmp_path: Path):
    kb = SOPKnowledgeBase(_kb_dir())
    assert len(kb.list_documents()) >= 5
    hits = kb.search("ContainerOOMKilled 内存溢出 OOMKilled ExitCode 137", top_k=2)
    assert hits and hits[0]["filename"] == "02_memory_oom.md"
    hits_disk = kb.search("HostRootDiskLow 磁盘 策略 B 清理", top_k=1)
    assert hits_disk and hits_disk[0]["filename"] == "04_disk_pressure.md"

    watch_dir = tmp_path / "kb"
    watch_dir.mkdir()
    (watch_dir / "01.md").write_text("# 初始\n- **故障类别**：`cpu`\n高负载", encoding="utf-8")
    wkb = SOPKnowledgeBase(watch_dir)
    assert wkb.reload_if_changed() is None
    (watch_dir / "02.md").write_text("# 新增\n- **故障类别**：`memory`\nOOM", encoding="utf-8")
    reloaded = wkb.reload_if_changed()
    assert reloaded and reloaded["count"] == 2


def test_log_redaction_and_prefetch_real_content(tmp_path: Path):
    redacted = redact_sensitive("ERROR api_key=abc12345 password=mysecret")
    assert "abc12345" not in redacted and "mysecret" not in redacted

    app = create_app(_base_cfg(tmp_path, "prefetch"), enable_reconciler=False)
    fake, *_ = _make_fake_docker({
        "order-api": {"running": False, "status": "exited", "logs": b"INFO boot\nERROR OutOfMemoryError password=topsecret"}
    })
    _attach_fake_docker(app, fake)
    inc = {"id": "INC-T1", "service": "order-api", "container": "order-api", "title": "OOM", "category": "memory", "alert_names": ["ContainerOOMKilled"], "raw_alert_count": 1}
    traces, matched, bundle = app.state.agent._collect_prefetched_evidence(inc)
    items = {i["tool"]: i["result"] for i in bundle["prefetched_items"]}
    assert "OutOfMemoryError" in items["get_container_logs"]["log_excerpt"]
    assert "topsecret" not in items["get_container_logs"]["log_excerpt"]
    assert items["search_sop_knowledge"]["matches"][0]["excerpt"].strip()


# ==================== 2. 分级识别防误判与二分决策矩阵 ====================

def test_tier_classification_avoids_regex_false_positives():
    # 容器名叫 redis-gateway，但镜像是 nginx 网关镜像 -> 无状态代理，不误判为 Redis 数据库
    assert classify_container_tier("redis-gateway", image="nginx:1.27", labels={}) == "stateless"
    # 自研存储 order-store 镜像为自研业务镜像，store 不在强数据库词中 -> 无状态
    assert classify_container_tier("order-store", image="myorg/order-store:1.2", labels={}) == "stateless"
    # 数据库镜像精确识别（即使容器名不带 mysql）
    assert classify_container_tier("data-node-01", image="registry.example.com/mysql:8.0", labels={}) == "stateful"
    assert classify_container_tier("cache-a", image="redis:7-alpine", labels={}) == "stateful"
    assert classify_container_tier("my-redis-server", image="mycompany/redis-server:7", labels={}) == "stateful"
    # services.yaml 的 tier_override 显式分级生效；业务容器上的 opspilot.* Labels 不再参与识别
    assert classify_container_tier("cache-a", image="redis:7", tier_override="stateless") == "stateless"
    assert classify_container_tier("order-store", image="myorg/order-store:1", tier_override="critical") == "critical"
    assert classify_container_tier("cache-a", image="redis:7", labels={"opspilot.tier": "stateless"}) == "stateful"
    assert is_stateful_service("order-store", image="myorg/order-store:1") is False


def test_binary_decision_matrix(tmp_path: Path):
    yml = tmp_path / "matrix-services.yaml"
    yml.write_text("services:\n  - name: core-pay\n    tier: critical\n", encoding="utf-8")
    app = create_app(_base_cfg(tmp_path, "matrix", services_config_file=yml), enable_reconciler=False)
    rem = app.state.remediator
    fake, restarted, *_ = _make_fake_docker({
        "web-crash": {"running": False, "status": "exited", "exit_code": 1},
        "web-5xx": {"running": True, "status": "running", "exposed_ports": {"8080/tcp": {}}, "networks": {"opspilot_opspilot-net": {"IPAddress": "172.18.0.20"}}},
        "web-log": {"running": True, "status": "running", "logs": b"ERROR business failed\n" * 10},
        "web-clean-stop": {"running": False, "status": "exited", "exit_code": 0},
        "mysql-prod": {"running": False, "status": "exited", "image": "mysql:8.0"},
        "core-pay": {"running": False, "status": "exited"},
        "opspilot-backend": {"running": True, "status": "running"},
    })
    _attach_fake_docker(app, fake)
    rem._docker_client = fake

    def check(container, alertname, cat="availability", conf=0.9, action="restart_container", fclass="crash"):
        inc = {"id": f"INC-{container}", "service": container, "container": container, "title": container, "category": cat, "alert_names": [alertname], "tier": ""}
        rep = DiagnosisReport(summary="s", root_cause="rc", impact="im", confidence=conf, recommended_action=action, recommended_target=container, failure_class=fclass)
        cinfo = rem._inspect_container(container)
        return assess_remediation_decision(incident=inc, report=rep, container_info=cinfo)

    assert check("web-crash", "ContainerCrashed").decision == DECISION_AUTO
    assert check("web-5xx", "ContainerHttp5xx", "http_5xx").decision == DECISION_AUTO
    assert check("web-5xx", "ContainerPortUnreachable").decision == DECISION_AUTO
    assert check("web-log", "ContainerLogErrorStorm", "log_error", 0.85, "manual_escalation", "low_confidence").decision == DECISION_ESCALATE
    assert check("web-clean-stop", "ContainerStoppedUnexpectedly", "availability", 0.9, "manual_escalation", "clean_stop").decision == DECISION_ESCALATE
    assert check("mysql-prod", "ContainerCrashed").decision == DECISION_ESCALATE
    assert check("core-pay", "ContainerCrashed").decision == DECISION_ESCALATE
    assert check("web-5xx", "ContainerHttp5xx", "http_5xx", 0.6).decision == DECISION_ESCALATE
    assert check("web-crash", "ContainerCrashed", "general", 0.9, "restart_container", "hard_error").decision == DECISION_ESCALATE
    assert check("web-crash", "ContainerCrashed", "general", 0.9, "manual_escalation", "upstream").decision == DECISION_ESCALATE
    d_self = check("opspilot-backend", "ContainerUnhealthy")
    assert d_self.decision == DECISION_ESCALATE and d_self.is_self_protected

    # 宿主机非磁盘资源 -> 高危；宿主机磁盘 -> 策略 B 自动清理
    inc_host_cpu = {"id": "H1", "service": "cloud-host", "container": "", "category": "cpu", "alert_names": ["HostHighCPUUsage"]}
    rep_cpu = DiagnosisReport(summary="s", root_cause="r", impact="i", confidence=0.9, recommended_action="manual_escalation", failure_class="host_resource")
    assert assess_remediation_decision(incident=inc_host_cpu, report=rep_cpu).decision == DECISION_ESCALATE

    inc_disk = {"id": "H2", "service": "cloud-host", "container": "", "category": "disk", "alert_names": ["HostRootDiskLow"]}
    rep_disk = DiagnosisReport(summary="s", root_cause="r", impact="i", confidence=0.92, recommended_action="cleanup_docker_disk", failure_class="host_disk")
    d_disk = assess_remediation_decision(incident=inc_disk, report=rep_disk)
    assert d_disk.decision == DECISION_AUTO and d_disk.action == "cleanup_docker_disk" and d_disk.target == "docker-host"


# ==================== 3. 单向通知中心（HMAC 加签、单群通知、三卡片按紧急度 @ 人、钉钉/企微） ====================

def test_feishu_sign_single_group_and_card_mentions(tmp_path: Path, monkeypatch):
    """验证统一一个飞书群：全部卡片发往同一 Webhook；🟢/✅ 不 @ 人，只有 🔴 自动 @ 值班人，且 HMAC 加签正确。"""
    sec = "SECabcdefghijk"
    assert len(feishu_sign("1700000000", sec)) == 44

    calls: list[tuple[str, dict]] = []

    def fake_post(self, url, *args, **kwargs):
        calls.append((str(url), kwargs.get("json") or {}))
        r = MagicMock()
        r.raise_for_status.return_value = None
        r.json.return_value = {"code": 0, "errcode": 0}
        return r

    monkeypatch.setattr(httpx.Client, "post", fake_post)
    group_url = "https://open.feishu.cn/open-apis/bot/v2/hook/one-group"
    cfg = _base_cfg(
        tmp_path, "notify",
        feishu_webhook=group_url,
        feishu_webhook_secret=sec,
        feishu_alert_at_all=True,
        dingtalk_webhook="https://oapi.dingtalk.com/robot/send?access_token=dt",
        dingtalk_secret="SECding",
        wecom_webhook="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=wc",
    )
    n = Notifier(cfg)
    inc = {
        "id": "INC-N1", "service": "order-api", "container": "order-api", "owner": "订单组",
        "severity": "critical", "tier": "stateless", "mttr_seconds": 23.5,
    }
    rep = DiagnosisReport(
        summary="order-api 崩溃", root_cause="容器进程异常退出 ExitCode=137，未发现上游依赖宕机。",
        impact="订单创建接口短暂中断", confidence=0.92, evidence=["OOMKilled=true", "ExitCode=137"],
        recommended_action="restart_container", recommended_target="order-api",
        manual_steps=["执行 `docker logs --tail 100 order-api`"], diagnosis_duration_ms=3200,
    )
    rem_ok = {"action": "restart_container", "target": "order-api", "execution_output": "已优雅重启", "post_check_status": "passed", "post_check_detail": "复检通过，HTTP 200 · 9ms"}

    def card_texts(card: dict) -> str:
        return "".join(el.get("text", {}).get("content", "") for el in card.get("elements", []))

    # 1) 🟢 自愈报告：发同一个群、加签正确、绿色、绝不 @ 人
    calls.clear()
    assert n.send_auto_heal_report(inc, rep, rem_ok) is True
    fs_calls = [(u, p) for u, p in calls if "open.feishu.cn" in u]
    assert len(fs_calls) == 1 and fs_calls[0][0] == group_url
    fs_green = fs_calls[0][1]
    assert fs_green["sign"] == feishu_sign(fs_green["timestamp"], sec)
    assert fs_green["card"]["header"]["template"] == "green"
    assert "23.5s" in json.dumps(fs_green, ensure_ascii=False)
    assert "<at " not in card_texts(fs_green["card"]), "自愈成功报告不应 @ 人打扰"

    # 2) 🔴 高危告警：发同一个群、红色、自动 @ 值班人、含 owner 与排查命令、无按钮
    calls.clear()
    assert n.send_high_alert(inc, rep, escalation_reason="自愈失败升级", failure_detail="复检端口不通", kind="self_heal_failed") is True
    fs_calls = [(u, p) for u, p in calls if "open.feishu.cn" in u]
    assert len(fs_calls) == 1 and fs_calls[0][0] == group_url
    fs_red = fs_calls[0][1]
    assert fs_red["sign"] == feishu_sign(fs_red["timestamp"], sec)
    card_str = json.dumps(fs_red["card"], ensure_ascii=False)
    assert fs_red["card"]["header"]["template"] == "red"
    assert "订单组" in card_str and "docker logs --tail 100 order-api" in card_str
    assert '<at user_id="all">' in card_texts(fs_red["card"])
    assert '"button"' not in card_str and '"actions"' not in card_str

    # 3) ✅ 恢复闭环：发同一个群、绿色、不 @ 人
    calls.clear()
    assert n.send_recovery_notice(inc, reason="已恢复", recovery_source="人工修复") is True
    fs_calls = [(u, p) for u, p in calls if "open.feishu.cn" in u]
    assert len(fs_calls) == 1 and fs_calls[0][0] == group_url
    fs_ok = fs_calls[0][1]
    assert fs_ok["card"]["header"]["template"] == "green"
    assert "<at " not in card_texts(fs_ok["card"])

    # 4) 关闭 @all 但指定 oncall open_ids -> 只 @ 指定成员；钉钉/企微兼容通道照常发送
    cfg2 = _base_cfg(tmp_path, "notify2", feishu_webhook=group_url, feishu_alert_at_all=False, feishu_oncall_open_ids=["ou_oncall1"])
    n2 = Notifier(cfg2)
    calls.clear()
    assert n2.send_high_alert(inc, rep, escalation_reason="高危") is True
    fs2 = next(p for u, p in calls if "open.feishu.cn" in u)
    txt2 = card_texts(fs2["card"])
    assert '<at user_id="ou_oncall1">' in txt2 and '<at user_id="all">' not in txt2

    calls.clear()
    n.send_high_alert(inc, rep, escalation_reason="通道兼容")
    dt_url, dt_payload = next((u, p) for u, p in calls if "oapi.dingtalk.com" in u)
    assert "timestamp=" in dt_url and "sign=" in dt_url and dt_payload["msgtype"] == "markdown"
    assert any("qyapi.weixin.qq.com" in u for u, _ in calls)


# ==================== 4. 端到端自愈、失败升级、熔断冷却、磁盘策略 B、人工核销 ====================

def test_e2e_running_stateless_5xx_auto_heal_and_webhook_routing(tmp_path: Path, monkeypatch):
    sent_payloads: list[tuple[str, dict]] = []
    orig_post = httpx.Client.post

    def fake_post(self, url, *args, **kwargs):
        if not str(url).startswith("https://"):
            return orig_post(self, url, *args, **kwargs)
        sent_payloads.append((str(url), kwargs.get("json") or {}))
        r = MagicMock()
        r.raise_for_status.return_value = None
        r.json.return_value = {"code": 0}
        return r

    monkeypatch.setattr(httpx.Client, "post", fake_post)
    cfg = _base_cfg(
        tmp_path, "e2e_heal",
        feishu_webhook="https://open.feishu.cn/open-apis/bot/v2/hook/group",
    )
    yml = tmp_path / "e2e-services.yaml"
    yml.write_text("services:\n  - name: order-api\n    tier: stateless\n    owner: 订单组\n", encoding="utf-8")
    cfg.services_config_file = yml
    app = create_app(cfg, enable_reconciler=False)
    fake, restarted, started, specs = _make_fake_docker({
        "order-api": {
            "running": True, "status": "running", "health": "", "image": "myorg/order-api:2.1",
            "exposed_ports": {"8080/tcp": {}},
            "networks": {"opspilot_opspilot-net": {"IPAddress": "172.18.0.10"}},
        }
    })
    # 真实故障状态模拟：重启/拉起后故障态解除
    fail_state = {"failing": True}
    base_get = fake.containers.get
    raw_container = base_get("order-api")
    orig_restart = raw_container.restart
    orig_start = raw_container.start

    class _HealingContainer:
        def __init__(self, inner):
            self._inner = inner
            self.name = inner.name

        def __getattr__(self, item):
            return getattr(self._inner, item)

        def restart(self, timeout=10):
            orig_restart(timeout=timeout)
            fail_state["failing"] = False

        def start(self):
            orig_start()
            fail_state["failing"] = False

    fake.containers.get = lambda name: _HealingContainer(base_get(name)) if name == "order-api" else base_get(name)

    def dynamic_probe(*, host, port, scheme="tcp", path="/", timeout=2.5, http_fallback_tcp=False):
        if fail_state["failing"]:
            return {"ok": False, "protocol": "http", "target": f"http://{host}:{port}{path}", "status_code": 503, "latency_ms": 12, "error": "HTTP 503"}
        return _ok_probe(f"http://{host}:{port}{path}", 200)

    _attach_fake_docker(app, fake)
    client = TestClient(app)

    with patch("app.core.docker_watcher.probe_endpoint", side_effect=dynamic_probe), \
         patch("app.agent.tools.probe_endpoint", side_effect=dynamic_probe), \
         _llm_patch(app, recommended_action="restart_container", failure_class="hang_or_5xx", confidence=0.9), \
         patch("app.remediation.executor.run_multi_strategy_probe") as mp_exec_probe:
        def exec_probe(*args, **kwargs):
            if fail_state["failing"]:
                return {"ok": False, "strategy": "port_probe", "primary": dynamic_probe(host="172.18.0.10", port=8080), "results": [dynamic_probe(host="172.18.0.10", port=8080)], "endpoints": [{"port": 8080}]}
            okp = _ok_probe()
            return {"ok": True, "strategy": "port_probe", "primary": okp, "results": [okp], "endpoints": [{"port": 8080}]}

        mp_exec_probe.side_effect = exec_probe
        r = client.post("/api/v1/alerts/webhook", json={
            "alerts": [{
                "status": "firing",
                "labels": {"alertname": "ContainerHttp5xx", "service": "order-api", "container": "order-api", "severity": "critical", "category": "http_5xx"},
                "annotations": {"summary": "order-api 持续 HTTP 503"},
            }]
        })
        assert r.status_code == 200
        inc_id = r.json()["created_incidents"][0]
        _wait_done(app.state.db, [inc_id])
        _wait_until(lambda: len([u for u, _ in sent_payloads if "/hook/group" in u]) >= 1)

    inc_detail = client.get(f"/api/v1/incidents/{inc_id}").json()
    inc = inc_detail["incident"]
    assert inc["status"] == "resolved"
    assert inc["resolution_source"] == "ai-auto"
    assert inc["mttr_seconds"] is not None and inc["mttr_seconds"] >= 1.0
    assert inc["diagnosed_at"] is not None
    rem = inc_detail["remediations"][0]
    assert rem["status"] == "succeeded" and rem["post_check_status"] == "passed"
    assert "order-api" in restarted
    assert inc["owner"] == "订单组"
    fs_urls = [u for u, _ in sent_payloads if "open.feishu.cn" in u]
    assert len(fs_urls) == 1 and fs_urls[0] == "https://open.feishu.cn/open-apis/bot/v2/hook/group"
    fs_card = next(p for u, p in sent_payloads if "open.feishu.cn" in u)
    assert "自愈闭环" in fs_card["card"]["header"]["title"]["content"]


def test_stale_alert_does_not_trigger_redundant_restart(tmp_path: Path):
    """残留/重复告警到达时若容器与探活已恢复正常，直接安静核销，绝不二次重启。"""
    app = create_app(_base_cfg(tmp_path, "stale_alert"), enable_reconciler=False)
    fake, restarted, started, specs = _make_fake_docker({
        "web-recovered": {
            "running": True, "status": "running", "health": "",
                        "exposed_ports": {"8080/tcp": {}},
            "networks": {"opspilot_opspilot-net": {"IPAddress": "172.18.0.77"}},
        }
    })
    _attach_fake_docker(app, fake)
    now = time.time()
    app.state.db.create_incident({
        "id": "INC-STALE1", "service": "web-recovered", "container": "web-recovered", "title": "残留 5xx 告警",
        "category": "http_5xx", "alert_names": ["ContainerHttp5xx"], "status": "open",
        "created_at": now, "updated_at": now, "last_alert_at": now,
    })
    rep = DiagnosisReport(
        summary="s", root_cause="r", impact="i", confidence=0.88,
        recommended_action="restart_container", recommended_target="web-recovered", failure_class="hang_or_5xx",
    )
    with patch("app.remediation.executor.run_multi_strategy_probe", return_value={"ok": True, "strategy": "port_probe", "primary": _ok_probe(), "results": [_ok_probe()], "endpoints": [{"port": 8080}]}):
        out = app.state.remediator.handle_diagnosis(app.state.db.get_incident("INC-STALE1"), rep)
    assert out.get("skipped") == "recovered_before_action"
    assert app.state.db.get_incident("INC-STALE1")["status"] == "resolved"
    assert "web-recovered" not in restarted and "web-recovered" not in started


def test_lifespan_startup_recovery_and_clean_shutdown(tmp_path: Path):
    """覆盖 enable_reconciler=True 的真实 FastAPI lifespan 启动恢复与后台控制器平滑停机。"""
    cfg = _base_cfg(tmp_path, "lifespan", docker_events_enabled=True, reconcile_interval_seconds=2)
    app = create_app(cfg, enable_reconciler=True)
    fake, restarted, started, specs = _make_fake_docker({
        "boot-crash": {
            "running": False, "status": "exited", "exit_code": 1, "finished_at": _iso_utc(-5),
                    }
    })

    class _EmptyStream:
        def __iter__(self):
            return iter(())

        def close(self):
            pass

    fake.events = lambda **kwargs: _EmptyStream()
    _attach_fake_docker(app, fake)

    now = time.time()
    app.state.db.create_incident({
        "id": "INC-BOOT1", "service": "boot-crash", "container": "boot-crash", "title": "启动前遗留未闭环故障",
        "category": "availability", "alert_names": ["ContainerCrashed"], "status": "diagnosing",
        "created_at": now - 30, "updated_at": now - 30, "last_alert_at": now - 30,
    })

    with _llm_patch(app, recommended_action="restart_container", failure_class="crash"), TestClient(app) as client:
        assert client.get("/health").json()["status"] == "ok"
        assert client.get("/health").json()["llm_configured"] is True
        _wait_until(lambda: app.state.db.get_incident("INC-BOOT1")["status"] == "resolved", timeout=5.0)
    assert app.state.db.get_incident("INC-BOOT1")["status"] == "resolved"
    assert "boot-crash" in started


def test_e2e_self_heal_post_check_failure_escalates_to_high_alert(tmp_path: Path, monkeypatch):
    sent: list[tuple[str, dict]] = []
    orig_post = httpx.Client.post

    def fake_post(self, url, *args, **kwargs):
        if not str(url).startswith("https://"):
            return orig_post(self, url, *args, **kwargs)
        sent.append((str(url), kwargs.get("json") or {}))
        r = MagicMock()
        r.raise_for_status.return_value = None
        r.json.return_value = {"code": 0}
        return r

    monkeypatch.setattr(httpx.Client, "post", fake_post)
    cfg = _base_cfg(
        tmp_path, "fail_escalate",
        feishu_webhook="https://open.feishu.cn/open-apis/bot/v2/hook/group",
    )
    app = create_app(cfg, enable_reconciler=False)
    fake, restarted, started, _ = _make_fake_docker({
        "pay-api": {
            "running": False, "status": "exited", "exit_code": 137, "oom_killed": True,
            "logs": b"INFO booting...\n",
            "restart_logs": b"INFO boot...\nERROR Address already in use: bind 0.0.0.0:8080\n",  # 重启后端口冲突硬错
            "exposed_ports": {"8080/tcp": {}},
            "networks": {"opspilot_opspilot-net": {"IPAddress": "172.18.0.21"}},
        }
    })
    _attach_fake_docker(app, fake)
    client = TestClient(app)

    with _llm_patch(app, recommended_action="restart_container", failure_class="oom", confidence=0.9), \
         patch("app.remediation.executor.run_multi_strategy_probe") as mp_post, \
         patch("app.agent.tools.probe_endpoint", return_value=_ok_probe(status=500)):
        mp_post.return_value = {"ok": False, "strategy": "port_probe", "primary": _ok_probe(status=500), "results": [_ok_probe(status=500)], "endpoints": [{"port": 8080}]}
        # pay-api 重启前非零退出且无硬错，但执行时原始日志此时只有 INFO（模拟运行期端口被抢占）
        # 首次诊断时容器原 logs 不含端口冲突，只有 restart_logs 含 -> 确保原始 pre-check 不提前拦截
        # 上面 restart() 时才把 logs 替换成 restart_logs
        # 由于 remediator 执行前读 _read_logs 在 restart 前，故读到原始干净 logs
        r = client.post("/api/v1/alerts/webhook", json={
            "alerts": [{
                "status": "firing",
                "labels": {"alertname": "ContainerOOMKilled", "service": "pay-api", "container": "pay-api", "severity": "critical", "category": "memory"},
                "annotations": {"summary": "pay-api OOM"},
            }]
        })
        assert r.status_code == 200
        inc_id = r.json()["created_incidents"][0]
        _wait_done(app.state.db, [inc_id])

    detail = client.get(f"/api/v1/incidents/{inc_id}").json()
    inc = detail["incident"]
    assert inc["status"] == "escalated", f"期望升级为 escalated，实际 {inc['status']} / {inc.get('diagnosis')}"
    assert inc["status"] != "awaiting_approval" and inc.get("escalated_at") is not None
    rem = detail["remediations"][0]
    assert rem["status"] == "failed" and rem["post_check_status"] == "failed"
    assert "端口冲突" in (rem.get("post_check_detail") or "") or "Address already in use" in (rem.get("post_check_detail") or "")
    assert "pay-api" in started

    _wait_until(lambda: len([u for u, _ in sent if "open.feishu.cn" in u]) >= 1)
    fs_cards = [p for u, p in sent if "open.feishu.cn" in u]
    assert all(u == "https://open.feishu.cn/open-apis/bot/v2/hook/group" for u, _ in sent if "open.feishu.cn" in u)
    assert len(fs_cards) == 1
    assert "自愈失败升级" in fs_cards[0]["card"]["header"]["title"]["content"]


def test_cooldown_and_hourly_circuit_breaker_escalate_immediately(tmp_path: Path):
    app = create_app(_base_cfg(tmp_path, "breaker", remediation_cooldown_seconds=300, remediation_max_per_hour=2), enable_reconciler=False)
    fake, restarted, *_ = _make_fake_docker({
        "web-a": {"running": False, "status": "exited", "exit_code": 1, }
    })
    _attach_fake_docker(app, fake)
    db = app.state.db
    client = TestClient(app)

    # 冷却期内已有 1 次执行记录 -> 拒绝再次重启并立即升级
    db.create_remediation({
        "incident_id": "", "action": "restart_container", "target": "web-a", "status": "succeeded",
        "executed_at": time.time() - 20, "operator": "ai-auto",
    })
    with _llm_patch(app):
        r1 = client.post("/api/v1/alerts/webhook", json={"alerts": [{"status": "firing", "labels": {"alertname": "ContainerCrashed", "service": "web-a", "container": "web-a", "severity": "critical"}}]})
        _wait_done(db, r1.json()["created_incidents"])
    inc1 = client.get(f"/api/v1/incidents/{r1.json()['created_incidents'][0]}").json()["incident"]
    assert inc1["status"] == "escalated"
    assert "web-a" not in restarted

    # 把冷却记录挪到冷却期外但仍在 1 小时内，再补 1 条达到每小时上限 2 次 -> 触发熔断
    rems = [r for r in db.list_remediations() if r["status"] == "succeeded"]
    db.update_remediation(rems[0]["id"], executed_at=time.time() - 400)
    db.create_remediation({
        "incident_id": "", "action": "restart_container", "target": "web-a", "status": "failed",
        "executed_at": time.time() - 200, "operator": "ai-auto",
    })
    # 直接用引擎针对该目标验证熔断分支
    cinfo = app.state.remediator._inspect_container("web-a")
    rep = DiagnosisReport(summary="s", root_cause="r", impact="i", confidence=0.92, recommended_action="restart_container", recommended_target="web-a", failure_class="crash")
    inc_fake = {"id": "INC-CB-TEST", "service": "web-a", "container": "web-a", "title": "crash", "category": "availability", "alert_names": ["ContainerCrashed"]}
    db.create_incident({**inc_fake, "created_at": time.time(), "updated_at": time.time()})
    out = app.state.remediator.handle_diagnosis(inc_fake, rep)
    assert out["decision"] == "escalate"
    assert "熔断" in out["reason"]
    assert "web-a" not in restarted


def test_disk_strategy_b_cleanup_then_recheck(tmp_path: Path, monkeypatch):
    from collections import namedtuple

    du_named = namedtuple("usage", ["total", "used", "free"])
    sent = []

    def fake_post(self, url, *args, **kwargs):
        sent.append((str(url), kwargs.get("json") or {}))
        raise httpx.ConnectError("no prom in test")  # Prometheus 不可达 -> 回落本地挂载水位

    monkeypatch.setattr(httpx.Client, "post", fake_post)
    monkeypatch.setattr(httpx.Client, "get", fake_post)

    app = create_app(_base_cfg(tmp_path, "diskb", disk_usage_threshold_percent=85.0), enable_reconciler=False)
    fake, *_ = _make_fake_docker({"cloud-host": {"running": True}})
    _attach_fake_docker(app, fake)

    # 第一次磁盘清理：清理后水位从 92% 降到 78% -> 成功闭环
    app2 = create_app(_base_cfg(tmp_path, "diskb2", disk_usage_threshold_percent=85.0), enable_reconciler=False)
    _attach_fake_docker(app2, fake)
    seq2 = iter([du_named(100, 92, 8), du_named(100, 78, 22)])
    monkeypatch.setattr("app.remediation.executor.shutil.disk_usage", lambda _: next(seq2))
    client2 = TestClient(app2)
    # 直接调用 db + 引擎验证 Option B 两分支
    now = time.time()
    inc_a = app2.state.db.create_incident({
        "id": "INC-DA", "service": "cloud-host", "container": "", "title": "disk", "category": "disk",
        "alert_names": ["HostRootDiskLow"], "created_at": now, "updated_at": now,
    })
    out_a = app2.state.remediator.handle_diagnosis(inc_a, DiagnosisReport(
        summary="disk", root_cause="r", impact="i", confidence=0.92, recommended_action="cleanup_docker_disk", failure_class="host_disk"
    ))
    assert out_a.get("status") == "succeeded", f"disk cleanup success failed: {out_a}"
    assert app2.state.db.get_incident("INC-DA")["status"] == "resolved"

    # 第二次场景：清理后水位仍 91% -> 立即升级 escalated（不受清理冷却影响结果）
    app3 = create_app(_base_cfg(tmp_path, "diskb3", disk_usage_threshold_percent=85.0), enable_reconciler=False)
    _attach_fake_docker(app3, fake)
    seq3 = iter([du_named(100, 92, 8), du_named(100, 91, 9)])
    monkeypatch.setattr("app.remediation.executor.shutil.disk_usage", lambda _: next(seq3))
    now = time.time()
    app3.state.db.create_incident({
        "id": "INC-DB", "service": "cloud-host", "container": "", "title": "disk", "category": "disk",
        "alert_names": ["HostRootDiskLow"], "created_at": now, "updated_at": now,
    })
    out_b = app3.state.remediator.handle_diagnosis(
        app3.state.db.get_incident("INC-DB"),
        DiagnosisReport(summary="disk", root_cause="r", impact="i", confidence=0.92, recommended_action="cleanup_docker_disk", failure_class="host_disk"),
    )
    assert out_b["decision"] == "escalate"
    assert app3.state.db.get_incident("INC-DB")["status"] == "escalated"
    assert any(k == "images.prune" for k, _ in fake._prune_calls) and any(k == "api.prune_builds" for k, _ in fake._prune_calls)
    # 确认只清理 dangling 镜像，绝不全量清空镜像
    assert ("images.prune", {"dangling": True}) in fake._prune_calls


def test_manual_recovery_reconciler_auto_closes_and_sends_recovery_notice(tmp_path: Path, monkeypatch):
    sent = []
    orig_post = httpx.Client.post

    def fake_post(self, url, *args, **kwargs):
        if not str(url).startswith("https://"):
            return orig_post(self, url, *args, **kwargs)
        sent.append((str(url), kwargs.get("json") or {}))
        r = MagicMock()
        r.raise_for_status.return_value = None
        r.json.return_value = {"code": 0}
        return r

    monkeypatch.setattr(httpx.Client, "post", fake_post)
    app = create_app(_base_cfg(tmp_path, "reconcile", feishu_webhook="https://open.feishu.cn/hook/info"), enable_reconciler=False)
    fake, restarted, started, specs = _make_fake_docker({
        "redis-master": {"running": False, "status": "exited", "exit_code": 1, "image": "redis:7"}
    })
    _attach_fake_docker(app, fake)
    client = TestClient(app)

    # Redis 宕机 -> 严禁自动重启，升级 escalated
    with _llm_patch(app, recommended_action="restart_container", failure_class="crash"):
        r = client.post("/api/v1/alerts/webhook", json={"alerts": [{
            "status": "firing", "labels": {"alertname": "ContainerCrashed", "service": "redis-master", "container": "redis-master", "severity": "critical", "category": "availability"}
        }]})
        inc_id = r.json()["created_incidents"][0]
        _wait_done(app.state.db, [inc_id])
    assert client.get(f"/api/v1/incidents/{inc_id}").json()["incident"]["status"] == "escalated"
    assert "redis-master" not in restarted and "redis-master" not in started

    # 人工手动启动 Redis（模拟 docker start），并把 escalated_at 往前拨满足宽限期
    specs["redis-master"].update(running=True, status="running", exit_code=0, started_at=_iso_utc(0))
    app.state.db.update_incident(inc_id, escalated_at=time.time() - 60)

    verified = app.state.remediator.reconcile_manual_recovery()
    assert inc_id in verified
    inc = client.get(f"/api/v1/incidents/{inc_id}").json()["incident"]
    assert inc["status"] == "resolved" and inc["resolution_source"] == "manual-recovery" and inc["mttr_seconds"] > 0
    assert _wait_until(lambda: any("恢复闭环" in json.dumps(p, ensure_ascii=False) for _, p in sent))


# ==================== 5. Silence 维护静默与取消 ====================

def test_silences_api_crud_and_suppression(tmp_path: Path):
    app = create_app(_base_cfg(tmp_path, "silence", api_admin_token="admin-tok"), enable_reconciler=False)
    fake, restarted, started, _ = _make_fake_docker({
        "deploy-web": {"running": False, "status": "exited", "exit_code": 1, }
    })
    _attach_fake_docker(app, fake)
    client = TestClient(app)

    # 无 token 创建静默 403
    assert client.post("/api/v1/silences", json={"service": "deploy-web", "duration_minutes": 15}).status_code == 403
    r_s = client.post("/api/v1/silences", headers={"X-OpsPilot-Token": "admin-tok"}, json={"service": "deploy-web", "duration_minutes": 10, "reason": "发布", "operator": "ci"})
    assert r_s.status_code == 200
    sil_id = r_s.json()["silence"]["id"]

    with _llm_patch(app):
        # Webhook 入站鉴权：开启 admin token 后无 token 注入告警必须拒绝
        r_unauth = client.post("/api/v1/alerts/webhook", json={"alerts": [{"status": "firing", "labels": {"alertname": "ContainerCrashed", "service": "deploy-web", "container": "deploy-web", "severity": "critical"}}]})
        assert r_unauth.status_code == 403

        auth_h = {"X-OpsPilot-Token": "admin-tok"}
        # 静默期间触发 deploy-web 崩溃 -> 不建事件、不重启、不告警
        r = client.post("/api/v1/alerts/webhook", headers=auth_h, json={"alerts": [{"status": "firing", "labels": {"alertname": "ContainerCrashed", "service": "deploy-web", "container": "deploy-web", "severity": "critical"}}]})
        body = r.json()
        assert body["created_incidents"] == [] and body["silenced_count"] == 1
        assert restarted == [] and started == []

        # 其他未静默服务不受影响
        r_other = client.post("/api/v1/alerts/webhook", headers=auth_h, json={"alerts": [{"status": "firing", "labels": {"alertname": "ContainerCrashed", "service": "other-svc", "container": "other-svc", "severity": "critical"}}]})
        assert len(r_other.json()["created_incidents"]) == 1

        assert len(client.get("/api/v1/silences?active_only=true").json()["items"]) == 1
        # 取消静默后恢复正常监测
        assert client.post(f"/api/v1/silences/{sil_id}/cancel", headers={"X-OpsPilot-Token": "admin-tok"}).status_code == 200
        assert client.get("/api/v1/silences?active_only=true").json()["total"] == 0
        r2 = client.post("/api/v1/alerts/webhook", headers=auth_h, json={"alerts": [{"status": "firing", "labels": {"alertname": "ContainerCrashed", "service": "deploy-web", "container": "deploy-web", "severity": "critical"}}]})
        assert len(r2.json()["created_incidents"]) == 1
        _wait_done(app.state.db, r2.json()["created_incidents"])
        assert "deploy-web" in started


# ==================== 6. DockerWatcher：Events 秒级、多端口无历史成功门槛、时间游标日志 ====================

def test_watcher_events_stream_and_clean_stop_protection():
    fake, *_ = _make_fake_docker({
        "web-live": {"running": True, "status": "running", "networks": {}},
        "stop-me": {"running": True, "status": "running", "networks": {}},
    })
    w = DockerWatcher(docker_client=fake, probe_grace_seconds=0)
    w.scan_once()  # 建立基线

    # 1) oom 事件秒级触发
    alerts_oom = w.process_event({"Type": "container", "Action": "oom", "Actor": {"Attributes": {"name": "web-live"}}})
    assert len(alerts_oom) == 1 and alerts_oom[0].labels["alertname"] == "ContainerOOMKilled"
    assert alerts_oom[0].status == "firing"

    # 2) health_status: healthy 秒级恢复
    w.process_event({"Type": "container", "Action": "health_status: unhealthy", "Actor": {"Attributes": {"name": "web-live"}}})
    rec = w.process_event({"Type": "container", "Action": "health_status: healthy", "Actor": {"Attributes": {"name": "web-live"}}})
    assert any(a.status == "resolved" and a.labels["alertname"] == "ContainerUnhealthy" for a in rec)

    # 3) 人工 docker stop：kill(SIGTERM) + die(0) -> 不触发秒级崩溃，也不被周期巡检当成意外退出自动告警
    assert w.process_event({"Type": "container", "Action": "kill", "Actor": {"Attributes": {"name": "stop-me", "signal": "15"}}}) == []
    assert w.process_event({"Type": "container", "Action": "die", "Actor": {"Attributes": {"name": "stop-me", "exitCode": "0"}}}) == []
    # 模拟人工停止后容器变为 exited 0
    c = fake.containers.get("stop-me")
    specs = fake._specs["stop-me"]
    specs.update(running=False, status="exited", exit_code=0)
    a_scan = w.scan_once()
    assert not any(a.labels.get("container") == "stop-me" and a.status == "firing" for a in a_scan)


def test_watcher_multiport_no_ever_ok_gate_and_incremental_log_cursor():
    fake, *_ = _make_fake_docker({
        "multi-app": {
            "running": True, "status": "running", "started_at": _iso_utc(-300),
            "exposed_ports": {"8080/tcp": {}, "9090/tcp": {}},
            "networks": {"biz-net": {"IPAddress": "172.25.0.9"}},
            "logs": b"INFO ok\n",
        }
    })
    w = DockerWatcher(docker_client=fake, probe_grace_seconds=0, enable_log_watch=True, log_error_threshold=5, exclude_regex="ignore-this")

    # 容器自启动以来从未探测成功过（无历史成功），8080 一直 503 而 9090 正常 -> 第2次必须报 8080 的 5xx
    with patch("app.core.docker_watcher.probe_endpoint") as mp:
        def side(*, host, port, scheme="tcp", path="/", timeout=2.5, http_fallback_tcp=False):
            if int(port) == 8080:
                return {"ok": False, "protocol": "http", "target": f"http://{host}:{port}/", "status_code": 503, "latency_ms": 5, "error": "HTTP 503"}
            return _ok_probe(f"tcp://{host}:{port}")
        mp.side_effect = side
        w._initialized = True  # 跳过停机基线干扰，直接验证探活防抖
        a1 = w.scan_once()
        assert not any(a.labels["alertname"] in ("ContainerHttp5xx", "ContainerPortUnreachable") for a in a1)
        a2 = w.scan_once()
        assert any(a.labels["alertname"] in ("ContainerHttp5xx", "ContainerPortUnreachable") and a.labels["container"] == "multi-app" for a in a2)

    # 增量日志：不传小 tail=80，带 timestamps=True 全量增量拉取；支持 exclude 正则
    logs_kwargs_calls = []
    big_logs = b"\n".join([b"INFO normal request line"] * 200 + [b"ERROR ignore-this harmless"] * 10 + [b"ERROR real crash exception"] * 6)

    class _LogC:
        def logs(self, **kwargs):
            logs_kwargs_calls.append(kwargs)
            out = []
            base = datetime.now(timezone.utc)
            for i, line in enumerate(big_logs.splitlines()):
                ts = (base + timedelta(milliseconds=i * 2)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                out.append(f"{ts} {line.decode()}")
            return "\n".join(out).encode()

    w2 = DockerWatcher(docker_client=MagicMock(), enable_port_probe=False, enable_log_watch=True, log_error_threshold=5, exclude_regex="ignore-this")
    cnt, sample = w2._check_log_error_storm(_LogC(), "log-svc", time.time())
    assert logs_kwargs_calls[0]["timestamps"] is True
    assert logs_kwargs_calls[0].get("tail") is None  # 绝不截断为 tail=80 导致高吞吐日志冲掉报错
    assert cnt == 6 and "real crash" in sample  # 16 条原始 ERROR 中 10 条命中排除正则，仅 6 条真实报错计入


def test_probe_endpoint_protocol_fallback_vs_timeout():
    # HTTP 协议不符（如 Redis/MySQL 二进制协议）-> 自动 TCP 兜底判定存活
    with patch("app.core.docker_watcher.httpx.Client") as mc, patch("app.core.docker_watcher.socket.create_connection") as ms:
        inst = mc.return_value.__enter__.return_value
        inst.get.side_effect = httpx.RemoteProtocolError("Server disconnected without sending a response")
        ms.return_value.__enter__.return_value = MagicMock()
        res = probe_endpoint(host="127.0.0.1", port=9000, scheme="http", http_fallback_tcp=True)
        assert res["ok"] is True and res["protocol"] == "tcp-fallback"

    # 超时说明应用假死 -> 绝不用 TCP 连通掩盖超时
    with patch("app.core.docker_watcher.httpx.Client") as mc, patch("app.core.docker_watcher.socket.create_connection") as ms:
        inst = mc.return_value.__enter__.return_value
        inst.get.side_effect = httpx.ReadTimeout("timed out")
        ms.return_value.__enter__.return_value = MagicMock()
        res2 = probe_endpoint(host="127.0.0.1", port=8080, scheme="http", http_fallback_tcp=True)
        assert res2["ok"] is False and not ms.called


# ==================== 7. 服务发现、FileSD 同步、网络接入与体检 API ====================

def test_discovery_filesd_sync_and_services_api(tmp_path: Path):
    yml = tmp_path / "disc-services.yaml"
    yml.write_text(
        """
services:
  - name: web-a
    tier: stateless
    owner: 支付组
    probe_url: http://web-a:8080/health
  - name: ext-url-svc
    probe_url: http://external.example.com:9000/health
  - name: mysql-x
    tier: stateful
    owner: DBA组
  - name: ignored-one
    managed: false
  - name: remote-ext-api
    tier: stateless
    owner: 外部接口组
    probe_url: http://10.99.88.77:8080/health
""",
        encoding="utf-8",
    )
    app = create_app(_base_cfg(tmp_path, "disc", services_config_file=yml), enable_reconciler=False)
    fake, *_ = _make_fake_docker({
        "web-a": {
            "running": True, "status": "running",
            # 故意贴上错误的业务标签，验证 Labels 被忽略、以 services.yaml 为准
            "labels": {"opspilot.tier": "critical", "opspilot.owner": "错误标签组"},
            "exposed_ports": {"8080/tcp": {}},
            "networks": {"opspilot_opspilot-net": {"IPAddress": "172.18.0.50"}},
        },
        "ext-url-svc": {
            "running": True, "status": "running",
            "networks": {"opspilot_opspilot-net": {"IPAddress": "172.18.0.55"}},
        },
        "mysql-x": {
            "running": True, "status": "running", "image": "mysql:8.0",
            "exposed_ports": {"3306/tcp": {}},
            "networks": {"opspilot_opspilot-net": {"IPAddress": "172.18.0.51"}},
        },
        "ignored-one": {
            # 标签写 true 也不生效，因为 services.yaml 里 managed: false
            "running": True, "status": "running", "labels": {"opspilot.managed": "true"},
            "exposed_ports": {"8080/tcp": {}}, "networks": {"opspilot_opspilot-net": {"IPAddress": "172.18.0.52"}},
        },
        "opspilot-backend": {
            "running": True, "status": "running", "exposed_ports": {"8000/tcp": {}},
            "networks": {"opspilot_opspilot-net": {"IPAddress": "172.18.0.53"}},
        },
    })
    _attach_fake_docker(app, fake)
    client = TestClient(app)

    with patch("app.core.discovery.get_self_network_context", return_value=({"opspilot_opspilot-net"}, "172.18.0.1")), \
         patch("app.core.discovery.probe_endpoint", return_value=_ok_probe("http://10.99.88.77:8080/health", 200)):
        r = client.get("/api/v1/services")
    assert r.status_code == 200
    body = r.json()
    by_name = {x["service"]: x for x in body["items"]}
    assert "web-a" in by_name and "mysql-x" in by_name and "remote-ext-api" in by_name
    assert "ignored-one" not in by_name and "opspilot-backend" not in by_name
    # YAML owner/tier 生效，故意贴错的标签被忽略
    assert by_name["web-a"]["owner"] == "支付组" and by_name["web-a"]["tier"] == "stateless"
    assert by_name["web-a"]["prometheus_synced"] is True
    assert by_name["mysql-x"]["tier"] == "stateful" and by_name["mysql-x"]["owner"] == "DBA组"
    # YAML 声明的纯外部服务也成功接入探测与 FileSD
    ext = by_name["remote-ext-api"]
    assert ext["external"] is True and ext["container"] == "" and ext["check_status"] == "OK"
    assert ext["owner"] == "外部接口组" and ext["prometheus_synced"] is True

    http_targets = json.loads((tmp_path / "disc-targets" / "targets_http.json").read_text(encoding="utf-8"))
    tcp_targets = json.loads((tmp_path / "disc-targets" / "targets_tcp.json").read_text(encoding="utf-8"))
    http_urls = [t for g in http_targets for t in g["targets"]]
    tcp_urls = [t for g in tcp_targets for t in g["targets"]]

    # 本容器名 probe_url 改写为可达容器 IP；外部域名与外部 YAML 服务 URL 原样保留
    assert "http://172.18.0.50:8080/health" in http_urls
    assert "http://external.example.com:9000/health" in http_urls
    assert "http://10.99.88.77:8080/health" in http_urls
    assert "172.18.0.51:3306" in tcp_urls and "172.18.0.51:3306" not in http_urls
    assert not any("172.18.0.52" in u for u in http_urls + tcp_urls)

    r_all = client.get("/api/v1/services?include_unmanaged=true&probe=false")
    all_names = {x["service"]: x for x in r_all.json()["items"]}
    assert all_names["ignored-one"]["check_status"] == "IGNORED" and all_names["ignored-one"]["managed"] is False
    assert all_names["opspilot-backend"]["check_status"] == "SELF_PROTECTED"


def test_yaml_catalog_and_dynamic_network_join(tmp_path: Path, monkeypatch):
    yml_path = tmp_path / "services.yaml"
    yml_path.write_text(
        """
services:
  - name: pay-svc
    tier: critical
    owner: 支付平台组
    probe_port: 9091
    managed: true
  - name: ignored-biz
    managed: false
""",
        encoding="utf-8",
    )
    cfg = _base_cfg(tmp_path, "yamlcat", services_config_file=yml_path, docker_auto_join_networks=True)
    db = Database(tmp_path / "yamlcat-db.db")
    from app.core.discovery import ServiceDiscovery

    disc = ServiceDiscovery(cfg, db)
    sc1 = disc.resolve_container_config("pay-svc", labels={}, image="myorg/pay:1")
    assert sc1["tier"] == "critical" and sc1["owner"] == "支付平台组" and sc1["probe_port"] == 9091
    # 即使业务贴了对立的 Labels，services.yaml 依然唯一生效
    sc2 = disc.resolve_container_config("pay-svc", labels={"opspilot.tier": "stateless", "opspilot.managed": "false"}, image="myorg/pay:1")
    assert sc2["tier"] == "critical" and sc2["managed"] is True

    # 验证自动网络接入：将后端与 Blackbox 接入 biz-net（bridge），不接入 host 网络
    fake, *_ = _make_fake_docker({
        "opspilot-backend": {
            "id": "self-cid-123456", "running": True,
            "networks": {"opspilot_opspilot-net": {"NetworkID": "net-opspilot-1", "IPAddress": "172.18.0.4"}},
        },
        "opspilot-blackbox": {
            "id": "bb-cid-789012", "running": True,
            "networks": {"opspilot_opspilot-net": {"NetworkID": "net-opspilot-1", "IPAddress": "172.18.0.2"}},
        },
        "biz-app": {
            "running": True,
            "networks": {
                "biz-net": {"NetworkID": "net-biz-1", "IPAddress": "172.20.0.8"},
                "host": {"NetworkID": "net-host", "IPAddress": ""},
            },
                    },
        "ignored-biz": {
            "running": True,
            "networks": {"ignored-net": {"NetworkID": "net-ign-1", "IPAddress": "172.30.0.8"}},
        },
    })
    monkeypatch.setattr(socket, "gethostname", lambda: "opspilot-backend")
    disc._docker_client = fake
    disc.discover_and_sync(probe=False, attach_networks=True)
    disc.discover_and_sync(probe=False, attach_networks=True)

    connects = fake._network_connects
    assert ("net-biz-1", "self-cid-123456") in connects
    assert ("net-biz-1", "bb-cid-789012") in connects
    assert not any(nc[0] == "net-host" for nc in connects)
    assert not any(nc[0] == "net-ign-1" for nc in connects)  # YAML managed: false 不接入网络
    # 幂等：第二次同步不重复连接相同容器
    assert connects.count(("net-biz-1", "self-cid-123456")) == 1


# ==================== 8. SQLite WAL、指纹索引、遗留迁移与启动断点恢复 ====================

def test_sqlite_wal_fingerprint_index_and_legacy_migration(tmp_path: Path):
    db_path = tmp_path / "mig.db"
    # 构造一份旧版 SQLite（含 remediation_proposals 审批单与 awaiting_approval 事件）
    conn = sqlite3.connect(str(db_path))
    conn.executescript("""
        CREATE TABLE incidents (
            id TEXT PRIMARY KEY, service TEXT NOT NULL, container TEXT NOT NULL DEFAULT '',
            title TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'warning', category TEXT NOT NULL DEFAULT 'general',
            status TEXT NOT NULL DEFAULT 'open', raw_alert_count INTEGER NOT NULL DEFAULT 1,
            alert_names_json TEXT NOT NULL DEFAULT '[]', fingerprints_json TEXT NOT NULL DEFAULT '[]',
            resolved_fingerprints_json TEXT NOT NULL DEFAULT '[]', diagnosis_json TEXT,
            created_at REAL NOT NULL, updated_at REAL NOT NULL, resolved_at REAL, mttr_seconds REAL
        );
        CREATE TABLE remediation_proposals (
            id TEXT PRIMARY KEY, incident_id TEXT NOT NULL DEFAULT '', origin TEXT NOT NULL DEFAULT 'alert',
            action TEXT NOT NULL, target TEXT NOT NULL, risk_level TEXT NOT NULL,
            risk_warnings_json TEXT NOT NULL DEFAULT '[]', params_json TEXT NOT NULL DEFAULT '{}',
            reason TEXT NOT NULL, command_preview TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending_approval',
            approved_by TEXT, execution_output TEXT, post_check_status TEXT, post_check_detail TEXT,
            created_at REAL NOT NULL, expires_at REAL, executed_at REAL
        );
    """)
    now = time.time()
    conn.execute(
        "INSERT INTO incidents (id, service, container, title, status, fingerprints_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
        ("INC-OLD1", "old-svc", "old-svc", "历史审批中故障", "awaiting_approval", '["fp-old-1"]', now - 500, now - 10),
    )
    conn.execute(
        "INSERT INTO remediation_proposals (id, incident_id, action, target, risk_level, reason, command_preview, status, approved_by, created_at, executed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        ("REM-OLD-OK", "INC-OLD1", "restart_container", "old-svc", "SAFE", "auto", "docker restart old-svc", "succeeded", "ai-auto-safe", now - 400, now - 390),
    )
    conn.execute(
        "INSERT INTO remediation_proposals (id, incident_id, action, target, risk_level, reason, command_preview, status, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
        ("REM-OLD-PEND", "INC-OLD1", "restart_container", "old-svc", "MEDIUM", "need approve", "docker restart old-svc", "pending_approval", now - 100),
    )
    conn.commit()
    conn.close()

    db = Database(db_path)
    with sqlite3.connect(str(db_path)) as raw:
        assert raw.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        tbls = {r[0] for r in raw.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert "remediation_proposals" not in tbls
        assert "remediations" in tbls and "silences" in tbls and "incident_fingerprints" in tbls

    # 遗留审批中事件已恢复为 open 待重启接管，成功历史迁移保留，未执行审批单不计入重启次数
    assert db.get_incident("INC-OLD1")["status"] == "open"
    assert len(db.list_remediations(incident_id="INC-OLD1")) == 2
    assert len(db.get_recent_executions("old-svc", "restart_container", now - 3600)) == 1
    assert db.find_active_incident_by_fingerprint("fp-old-1")["id"] == "INC-OLD1"

    # 闭环后指纹索引 active=0 -> 同名指纹新故障可以新建 Incident 而不串旧单
    db.resolve_incident("INC-OLD1", operator="test", comment="done")
    assert db.find_active_incident_by_fingerprint("fp-old-1") is None


# ==================== 9. LLM 强约束 JSON、重试 Token、越权目标绑定与失败抛错 ====================

def test_llm_json_mode_retry_tokens_and_target_binding(tmp_path: Path):
    app = create_app(_base_cfg(tmp_path, "llmtest", llm_api_key="sk-test", llm_max_retries=2), enable_reconciler=False)
    fake, *_ = _make_fake_docker({"order-api": {"running": False, "status": "exited", "exit_code": 1}})
    _attach_fake_docker(app, fake)

    calls = []

    class FakeCompletions:
        def create(self, **kwargs):
            calls.append(kwargs)
            if len(calls) == 1:
                raise RuntimeError("upstream 429 rate limit")
            if kwargs.get("tools"):
                # 工具取证轮：直接返回空内容，使编排器进入最终 JSON 综合轮
                msg = SimpleNamespace(content="", tool_calls=None)
                return SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=None)
            # 验证最终 JSON 请求不带 tools 且带 response_format
            assert kwargs.get("response_format") == {"type": "json_object"}
            assert "tools" not in kwargs or kwargs.get("tools") is None
            msg = SimpleNamespace(
                content=json.dumps({
                    "summary": "order-api 崩溃退出",
                    "root_cause": "进程退出码 1，未发现上游连接异常",
                    "impact": "订单接口短暂不可用",
                    "confidence": 0.91,
                    "evidence": ["ExitCode=1"],
                    "recommended_action": "restart_container",
                    "recommended_target": "prod-mysql",  # 模拟 LLM 错误建议重启数据库！
                    "failure_class": "crash",
                    "action_reason": "无状态崩溃重启",
                    "manual_steps": ["docker logs --tail 100 order-api"],
                }, ensure_ascii=False),
                tool_calls=None,
            )
            return SimpleNamespace(
                choices=[SimpleNamespace(message=msg)],
                usage=SimpleNamespace(prompt_tokens=120, completion_tokens=60),
            )

    fake_client = MagicMock()
    fake_client.chat.completions = FakeCompletions()

    with patch.object(app.state.agent, "_create_openai_client", return_value=fake_client), \
         patch("time.sleep", return_value=None):
        inc = {"id": "INC-LLM1", "service": "order-api", "container": "order-api", "title": "crash", "category": "availability", "severity": "critical", "alert_names": ["ContainerCrashed"], "raw_alert_count": 1}
        rep = app.state.agent.diagnose(inc, [])

    assert rep.model_name == app.state.cfg.llm_model
    assert rep.prompt_tokens == 120 and rep.completion_tokens == 60
    # 越权目标绑定保护：绝不允许 LLM 指定重启 prod-mysql，强制收敛为事件容器 order-api
    assert rep.recommended_action == "restart_container" and rep.recommended_target == "order-api"

    # 全部 LLM 尝试失败 -> 直接抛错（已彻底移除本地规则引擎降级），由流水线安全升级人工
    bad_client = MagicMock()
    bad_client.chat.completions.create.side_effect = RuntimeError("llm down")
    with patch.object(app.state.agent, "_create_openai_client", return_value=bad_client), patch("time.sleep", return_value=None):
        with pytest.raises(Exception):
            app.state.agent.diagnose(inc, [])

    # 未配置 LLM_API_KEY -> 拒绝诊断并抛错
    app.state.cfg.llm_api_key = ""
    with pytest.raises(RuntimeError, match="LLM_API_KEY"):
        app.state.agent.diagnose(inc, [])
    app.state.cfg.llm_api_key = "sk-test"


# ==================== 10. API 鉴权、策略持久化、指标、防重入与统一指纹 ====================

def test_policy_persistence_admin_token_metrics_and_reentrancy(tmp_path: Path):
    cfg = _base_cfg(tmp_path, "pol", api_admin_token="secret-token")
    app = create_app(cfg, enable_reconciler=False)
    client = TestClient(app)

    assert client.get("/api/v1/policy").json()["auto_remediate_enabled"] is True
    assert client.put("/api/v1/policy", json={"auto_remediate_enabled": False}).status_code == 403
    r = client.put("/api/v1/policy", headers={"X-OpsPilot-Token": "secret-token"}, json={"auto_remediate_enabled": False})
    assert r.status_code == 200 and r.json()["auto_remediate_enabled"] is False

    # 用同一 SQLite 文件新建 app -> 总开关状态持久化生效
    cfg2 = _base_cfg(tmp_path, "pol2", api_admin_token="secret-token")
    cfg2.database_path = cfg.database_path
    app2 = create_app(cfg2, enable_reconciler=False)
    assert app2.state.cfg.auto_remediate_enabled is False

    m_txt = client.get("/metrics").text
    for metric in ("opspilot_managed_services_count", "opspilot_auto_healing_rate_percent", "opspilot_avg_mttd_seconds", "opspilot_avg_mttr_seconds"):
        assert metric in m_txt
    assert "opspilot_pending_approvals_count" not in m_txt

    # 事件级互斥锁防重入：并发触发同一 Incident 诊断只执行一次
    db = app.state.db
    now = time.time()
    db.create_incident({
        "id": "INC-LOCK1", "service": "lock-svc", "container": "lock-svc", "title": "t",
        "alert_names": ["ContainerCrashed"], "fingerprints": ["fp-lock"], "created_at": now, "updated_at": now, "last_alert_at": now,
    })
    fake, *_ = _make_fake_docker({"lock-svc": {"running": False, "status": "exited", "exit_code": 1}})
    _attach_fake_docker(app, fake)

    calls_cnt = {"n": 0}

    def slow_diag(*a, **kw):
        calls_cnt["n"] += 1
        time.sleep(0.2)
        return DiagnosisReport(summary="s", root_cause="r", impact="i", confidence=0.85, recommended_action="manual_escalation")

    with patch.object(app.state.agent, "diagnose", side_effect=slow_diag):
        threads = [threading.Thread(target=app.state.run_diagnosis_pipeline, args=("INC-LOCK1",)) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    assert calls_cnt["n"] == 1


def test_unified_fingerprint_ignores_alertmanager_hash_and_correlates_sources(tmp_path: Path):
    from app.core.deduplicator import AlertDeduplicator
    from app.models import AlertItem

    cfg = _base_cfg(tmp_path, "dedup")
    db = Database(tmp_path / "dedup.db")
    dedup = AlertDeduplicator(db, cfg)

    a1 = AlertItem(status="firing", fingerprint="am-random-111", labels={"alertname": "ContainerHttp5xx", "service": "svc-x", "container": "svc-x", "severity": "critical"})
    a2 = AlertItem(status="firing", fingerprint="docker-watcher-string", labels={"alertname": "ContainerHttp5xx", "service": "svc-x", "container": "svc-x", "severity": "critical"})
    assert compute_fingerprint(a1) == compute_fingerprint(a2)

    res1 = dedup.process_alerts([a1])
    assert len(res1.created_incidents) == 1
    # 不同 alertname（Alertmanager 的 ServiceProbeFailed）但同服务同容器在窗口内收敛至同一 Incident
    a3 = AlertItem(status="firing", labels={"alertname": "ServiceProbeFailed", "service": "svc-x", "container": "svc-x", "severity": "critical"})
    res2 = dedup.process_alerts([a3])
    assert res2.created_incidents == [] and res2.converged_incidents == res1.created_incidents

    # 不同容器副本不互相误关：svc-y 故障独立建单
    a4 = AlertItem(status="firing", labels={"alertname": "ContainerCrashed", "service": "svc-x", "container": "svc-y", "severity": "critical"})
    res3 = dedup.process_alerts([a4])
    assert len(res3.created_incidents) == 1 and res3.created_incidents[0] != res1.created_incidents[0]


def test_watcher_startup_grace_does_not_emit_false_recovery():
    """运行中 5xx 异常进入重启后，下一轮巡检恰逢启动探活宽限期，绝不发出误恢复 resolved。"""
    fake, *_ = _make_fake_docker({
        "hang-web": {
            "running": True, "status": "running", "started_at": _iso_utc(-120),
            "exposed_ports": {"8080/tcp": {}},
            "networks": {"opspilot_opspilot-net": {"IPAddress": "172.18.0.91"}},
        }
    })
    w = DockerWatcher(docker_client=fake, probe_grace_seconds=20)
    w._initialized = True
    with patch("app.core.docker_watcher.probe_endpoint", return_value=_ok_probe(status=503)):
        w.scan_once()
        a2 = w.scan_once()
        assert any(a.status == "firing" for a in a2)
        assert "hang-web:ContainerHttp5xx" in w._active_anomalies

    # 容器刚被重启 2 秒（处于 20s 探活宽限期）：本轮不执行端口探测，但绝不能把旧异常当成已恢复
    fake._specs["hang-web"]["started_at"] = _iso_utc(-2)
    with patch("app.core.docker_watcher.probe_endpoint") as mp:
        a_grace = w.scan_once()
        assert not mp.called, "宽限期内不应发起端口探测"
        assert not any(x.status == "resolved" for x in a_grace), f"宽限期误发恢复信号: {a_grace}"
        assert "hang-web:ContainerHttp5xx" in w._active_anomalies

    # 宽限期结束后真实探活恢复 200 -> 才允许发出 resolved
    fake._specs["hang-web"]["started_at"] = _iso_utc(-60)
    with patch("app.core.docker_watcher.probe_endpoint", return_value=_ok_probe(status=200)):
        a_ok = w.scan_once()
        assert any(x.status == "resolved" and x.labels["alertname"] == "ContainerHttp5xx" for x in a_ok)


def test_deduplicator_does_not_close_remediating_incident_on_resolved_signal(tmp_path: Path):
    from app.core.deduplicator import AlertDeduplicator
    from app.models import AlertItem

    cfg = _base_cfg(tmp_path, "remediating_lock")
    db = Database(tmp_path / "rem_lock.db")
    dedup = AlertDeduplicator(db, cfg)
    firing = AlertItem(status="firing", labels={"alertname": "ContainerHttp5xx", "service": "pay-svc", "container": "pay-svc", "severity": "critical", "category": "http_5xx"})
    res1 = dedup.process_alerts([firing])
    inc_id = res1.created_incidents[0]
    db.update_incident(inc_id, status="remediating")

    resolved = AlertItem(status="resolved", labels={"alertname": "ContainerHttp5xx", "service": "pay-svc", "container": "pay-svc", "severity": "critical"})
    res2 = dedup.process_alerts([resolved])
    assert res2.resolved_incidents == []
    assert db.get_incident(inc_id)["status"] == "remediating"


def test_env_example_comments_and_defaults():
    """校验 .env.example：每行配置正上方紧邻注释，且原样复制后产生的配置与代码默认值 100% 一致。"""
    import os
    from dotenv import dotenv_values

    import os as _os
    cands = [
        Path(_os.environ["ENV_EXAMPLE_FILE"]) if _os.environ.get("ENV_EXAMPLE_FILE") else Path("/nonexistent"),
        Path(__file__).resolve().parents[2] / ".env.example",
        Path(__file__).resolve().parents[1] / ".env.example",
    ]
    env_file = next((p for p in cands if p.exists()), cands[0])
    assert env_file.exists(), ".env.example missing"
    raw_lines = env_file.read_text(encoding="utf-8").splitlines()

    kv_count = 0
    for idx, line in enumerate(raw_lines):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        assert "=" in s, f"line {idx + 1} not KEY=VALUE: {line}"
        assert not s.startswith("#"), f"commented config line found at {idx + 1}"
        # 正上方紧邻注释，或属于上方有注释头的连续配置分组（如用户精简的分组写法）均合法
        j = idx - 1
        while j >= 0 and raw_lines[j].strip() and not raw_lines[j].strip().startswith("#"):
            j -= 1
        assert j >= 0 and raw_lines[j].strip().startswith("#"), f"line {idx + 1} ({s[:30]}) belongs to no commented block"
        kv_count += 1
    assert kv_count >= 35

    vals = {k: v for k, v in dotenv_values(env_file).items() if v is not None}
    with patch.dict(os.environ, {}, clear=True):
        default_cfg = Settings()
    with patch.dict(os.environ, vals, clear=True):
        example_cfg = Settings()
    import dataclasses as _dc
    fields_no_tok = [f.name for f in _dc.fields(Settings) if f.name != "api_admin_token"]
    assert all(getattr(example_cfg, k) == getattr(default_cfg, k) for k in fields_no_tok), "example defaults diverged"
    assert example_cfg.api_admin_token == "opspilot-admin-2026" and example_cfg.api_admin_token
    assert not example_cfg.llm_api_key
    assert example_cfg.auto_remediate_enabled is True


def test_llm_unconfigured_or_failing_never_auto_restarts(tmp_path: Path):
    """核心安全底线：未配置 LLM_API_KEY 或大模型持续报错时，绝不本地猜测重启容器，一律直接升级人工告警。"""
    # 场景 A：完全没填 LLM_API_KEY
    app_a = create_app(_base_cfg(tmp_path, "no_key", llm_api_key="", feishu_webhook=""), enable_reconciler=False)
    fake_a, restarted_a, started_a, _ = _make_fake_docker({
        "crash-nokey": {"running": False, "status": "exited", "exit_code": 1, }
    })
    _attach_fake_docker(app_a, fake_a)
    client_a = TestClient(app_a)
    assert client_a.get("/health").json()["llm_configured"] is False

    r = client_a.post("/api/v1/alerts/webhook", json={"alerts": [{
        "status": "firing", "labels": {"alertname": "ContainerCrashed", "service": "crash-nokey", "container": "crash-nokey", "severity": "critical", "category": "availability"}
    }]})
    inc_id_a = r.json()["created_incidents"][0]
    _wait_done(app_a.state.db, [inc_id_a])
    detail_a = client_a.get(f"/api/v1/incidents/{inc_id_a}").json()
    assert detail_a["incident"]["status"] == "escalated"
    assert detail_a["incident"]["diagnosis"] is None  # 没有本地规则引擎偷偷生成诊断
    assert restarted_a == [] and started_a == []
    assert all(rem["action"] == "manual_escalation" for rem in detail_a["remediations"])
    assert detail_a["audit_logs"] and any(a["event_type"] == "diagnosis_failed" for a in detail_a["audit_logs"])

    # 场景 B：填了 Key 但大模型服务持续报错（重试后仍失败）
    app_b = create_app(_base_cfg(tmp_path, "bad_key", llm_api_key="sk-bad", llm_max_retries=1), enable_reconciler=False)
    fake_b, restarted_b, started_b, _ = _make_fake_docker({
        "crash-llmdown": {"running": False, "status": "exited", "exit_code": 1, }
    })
    _attach_fake_docker(app_b, fake_b)
    bad_client = MagicMock()
    bad_client.chat.completions.create.side_effect = RuntimeError("401 invalid api key")
    client_b = TestClient(app_b)
    with patch.object(app_b.state.agent, "_create_openai_client", return_value=bad_client), patch("time.sleep", return_value=None):
        rb = client_b.post("/api/v1/alerts/webhook", json={"alerts": [{
            "status": "firing", "labels": {"alertname": "ContainerCrashed", "service": "crash-llmdown", "container": "crash-llmdown", "severity": "critical", "category": "availability"}
        }]})
        inc_id_b = rb.json()["created_incidents"][0]
        _wait_done(app_b.state.db, [inc_id_b])
    detail_b = client_b.get(f"/api/v1/incidents/{inc_id_b}").json()
    assert detail_b["incident"]["status"] == "escalated"
    assert detail_b["incident"]["diagnosis"] is None
    assert restarted_b == [] and started_b == []
    assert all(rem["action"] == "manual_escalation" for rem in detail_b["remediations"])


def test_explicit_probe_port_tcp_vs_http_scheme(tmp_path: Path):
    """services.yaml 只写 probe_port=6379 时必须按 TCP 探测并写入 TCP FileSD，不能被当成 HTTP 误判假死。"""
    from app.core.docker_watcher import extract_container_endpoints

    attrs = {
        "Config": {"Labels": {}, "ExposedPorts": {"6379/tcp": {}}},
        "NetworkSettings": {"Networks": {"biz-net": {"IPAddress": "172.28.0.9"}}, "Ports": {"6379/tcp": None}},
    }
    eps_tcp = extract_container_endpoints(attrs, tier="stateful", probe_url="", probe_port=6379)
    assert eps_tcp and all(e["scheme"] == "tcp" for e in eps_tcp)

    # Web 端口 probe_port=8080 用 HTTP 且带协议兜底；probe_url 保持严格不降级
    attrs2 = {
        "Config": {"Labels": {}, "ExposedPorts": {"8080/tcp": {}}},
        "NetworkSettings": {"Networks": {"biz-net": {"IPAddress": "172.28.0.10"}}, "Ports": {}},
    }
    eps_http = extract_container_endpoints(attrs2, tier="stateless", probe_url="", probe_port=8080)
    assert eps_http and eps_http[0]["scheme"] == "http" and eps_http[0]["http_fallback_tcp"] is True

    # YAML 配置端到端：6379 进入 targets_tcp.json 而不是 targets_http.json
    yml = tmp_path / "redis-svc.yaml"
    yml.write_text("services:\n  - name: cache-prod\n    tier: stateful\n    probe_port: 6379\n", encoding="utf-8")
    app = create_app(_base_cfg(tmp_path, "tcp_port_cfg", services_config_file=yml), enable_reconciler=False)
    fake, *_ = _make_fake_docker({
        "cache-prod": {
            "running": True, "status": "running", "image": "redis:7-alpine",
            "exposed_ports": {"6379/tcp": {}},
            "networks": {"biz-net": {"IPAddress": "172.28.0.9"}},
        }
    })
    _attach_fake_docker(app, fake)
    with patch("app.core.discovery.get_self_network_context", return_value=(set(), "172.18.0.1")), \
         patch("app.core.docker_watcher.probe_endpoint", return_value={"ok": True, "protocol": "tcp", "target": "tcp://172.28.0.9:6379", "status_code": None, "latency_ms": 1, "error": ""}):
        res = app.state.discovery.discover_and_sync(probe=True, attach_networks=False)
    http_urls = json.loads((tmp_path / "tcp_port_cfg-targets" / "targets_http.json").read_text(encoding="utf-8"))
    tcp_urls = json.loads((tmp_path / "tcp_port_cfg-targets" / "targets_tcp.json").read_text(encoding="utf-8"))
    flat_http = [u for g in http_urls for u in g["targets"]]
    flat_tcp = [u for g in tcp_urls for u in g["targets"]]
    assert flat_tcp and any("172.28.0.9:6379" in u for u in flat_tcp), flat_tcp
    assert not any("6379" in u for u in flat_http), flat_http
    rec = next(s for s in res["services"] if s["service"] == "cache-prod")
    assert rec["check_status"] == "OK"


def test_llm_disable_thinking_param_and_negotiation(tmp_path: Path):
    """LLM_DISABLE_THINKING=true 时发送 thinking=disabled；若网关不支持该参数则自动去掉重发且不消耗重试预算。"""
    app = create_app(_base_cfg(tmp_path, "think_off", llm_disable_thinking=True, llm_max_retries=1), enable_reconciler=False)
    agent = app.state.agent
    calls = []

    class FakeComp:
        def create(self, **kw):
            calls.append(kw)
            if kw.get("extra_body", {}).get("thinking"):
                raise RuntimeError("400 Bad Request: extra fields not permitted: thinking")
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content="{}", tool_calls=None))],
                usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5),
            )

    fc = MagicMock()
    fc.chat.completions.create = FakeComp().create
    usage = {"prompt": 0, "completion": 0}
    res = agent._call_llm(fc, usage, use_json_mode=True, model="Hy4.1-flash", messages=[])
    assert res is not None
    assert len(calls) == 2
    assert calls[0]["extra_body"] == {"thinking": {"type": "disabled"}}
    assert "extra_body" not in calls[1] and calls[1]["response_format"] == {"type": "json_object"}
    assert usage["prompt"] == 10 and usage["completion"] == 5


def test_deduplicator_concurrent_burst_atomicity(tmp_path: Path):
    """20 线程并发投递 60 条告警：必须收敛为恰好 1 个事件、raw_alert_count 精确为 60，无重复建单与计数丢失。"""
    import concurrent.futures
    from app.core.deduplicator import AlertDeduplicator
    from app.models import AlertItem

    cfg = _base_cfg(tmp_path, "conc_dedup")
    db = Database(tmp_path / "conc.db")
    dedup = AlertDeduplicator(db, cfg)

    def send_batch(i: int):
        aname = "ServiceProbeFailed" if i % 2 == 0 else "ContainerPortUnreachable"
        a = AlertItem(status="firing", labels={"alertname": aname, "service": "conc-svc", "container": "conc-svc", "severity": "critical"})
        return dedup.process_alerts([a])

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        res = list(pool.map(send_batch, range(60)))

    created_total = sum(len(r.created_incidents) for r in res)
    incs = db.list_incidents(limit=20)
    assert created_total == 1 and len(incs) == 1, f"duplicate incidents under concurrency: {created_total} / {len(incs)}"
    assert incs[0]["raw_alert_count"] == 60, f"raw_alert_count lost updates: {incs[0]['raw_alert_count']}"

def test_enterprise_alert_level_matrix():
    from app.core.risk import classify_alert_level
    from app.models import DiagnosisReport as ReportCls

    def DiagnosisReport(**kw):
        return ReportCls(summary='s', root_cause='r', impact='i', **kw)

    base_inc = {"id": "I1", "service": "svc", "severity": "critical", "category": "availability", "tier": "stateless", "alert_names": ["ContainerCrashed"]}
    assert classify_alert_level({**base_inc, "tier": "stateful"}, DiagnosisReport()) == "P1"
    assert classify_alert_level({**base_inc, "tier": "critical"}, DiagnosisReport()) == "P1"
    assert classify_alert_level(base_inc, DiagnosisReport(), kind="self_heal_failed") == "P1"
    assert classify_alert_level(base_inc, DiagnosisReport(failure_class="llm_diagnosis_failed")) == "P1"
    assert classify_alert_level(base_inc, DiagnosisReport(failure_class="host_disk")) == "P1"
    assert classify_alert_level({**base_inc, "category": "http_5xx", "alert_names": ["ContainerHttp5xx"]}, DiagnosisReport(failure_class="hang_or_5xx")) == "P1"

    assert classify_alert_level(base_inc, DiagnosisReport(failure_class="hard_error")) == "P2"
    assert classify_alert_level({**base_inc, "category": "http_5xx"}, DiagnosisReport(failure_class="upstream")) == "P2"

    warn_inc = {**base_inc, "severity": "warning", "category": "latency", "alert_names": ["ServiceSlowResponse"]}
    assert classify_alert_level(warn_inc, DiagnosisReport(failure_class="low_confidence")) == "P3"
    log_warn = {**base_inc, "severity": "warning", "category": "log_error", "alert_names": ["ContainerLogErrorStorm"]}
    assert classify_alert_level(log_warn, DiagnosisReport()) == "P3"
    # 日志告警但 AI 识别为代码硬错 -> 不降 P3，归 P2
    assert classify_alert_level(log_warn, DiagnosisReport(failure_class="hard_error")) == "P2"


def test_enterprise_cards_redaction_mentions_and_pure_display(tmp_path: Path, monkeypatch):
    from app.notify.notifier import fmt_time
    calls = []

    def fake_post(self, url, *args, **kwargs):
        calls.append((str(url), kwargs.get("json") or {}))
        r = MagicMock()
        r.raise_for_status.return_value = None
        r.json.return_value = {"code": 0}
        return r

    monkeypatch.setattr(httpx.Client, "post", fake_post)
    cfg = _base_cfg(
        tmp_path, "ent_card",
        feishu_webhook="https://open.feishu.cn/open-apis/bot/v2/hook/ent",
        feishu_alert_at_all=True,
        feishu_oncall_open_ids=["ou_111"],
    )
    n = Notifier(cfg)
    now = time.time()

    def all_text(card):
        parts = []
        for el in card.get("elements", []):
            if el.get("tag") == "div":
                parts.append(el["text"]["content"])
        return "\n".join(parts)

    # P1 红卡：@all + 指定值班人；脱敏密码与 Token；无按钮
    inc_p1 = {
        "id": "INC-P1", "service": "db-order", "container": "db-order", "image": "mysql:8.0", "owner": "DBA组",
        "severity": "critical", "category": "availability", "tier": "stateful", "alert_names": ["ContainerCrashed"],
        "created_at": now - 30,
    }
    rep_p1 = DiagnosisReport(
        summary="MySQL 容器退出", root_cause="使用密码 password=superSecret123 连接后进程崩溃，token: abcdef123456 泄露风险",
        impact="订单写入不可用", confidence=0.95, evidence=["OOMKilled=false, password=superSecret123", "ExitCode=137", "ev3", "ev4"],
        recommended_action="restart_container", failure_class="stateful",
        manual_steps=["执行 `docker logs --tail 50 db-order`"], model_name="Hy4.1-flash", diagnosis_duration_ms=2300,
    )
    assert n.send_high_alert(inc_p1, rep_p1, escalation_reason="有状态服务故障", kind="high_risk") is True
    fs_p1 = calls[-1][1]["card"]
    txt_p1 = all_text(fs_p1)
    dumped_p1 = json.dumps(fs_p1, ensure_ascii=False)
    assert fs_p1["header"]["template"] == "red" and "【P1 紧急】" in fs_p1["header"]["title"]["content"]
    assert '<at user_id="all">' in txt_p1 and '<at user_id="ou_111">' in txt_p1
    assert "superSecret123" not in dumped_p1 and "abcdef123456" not in dumped_p1
    assert "ev4" not in txt_p1  # Top3 证据截断
    assert "mysql:8.0" not in dumped_p1 and "镜像版本" not in txt_p1 and "影响范围" not in txt_p1 and "告警来源" not in txt_p1
    assert "发生时间" in txt_p1 and "持续时长" in txt_p1 and "事件编号" in txt_p1 and "归属团队/负责人" in txt_p1
    assert "AI 置信度" in txt_p1 and "定位说明" in txt_p1 and "AI 处置结果" in txt_p1 and "关键证据 Top3" in txt_p1 and "人工处置建议" in txt_p1
    assert "`" not in txt_p1, "飞书 lark_md 不应包含裸露反引号"
    assert '"button"' not in dumped_p1 and '"actions"' not in dumped_p1 and '"tag": "action"' not in dumped_p1

    # P2 橙卡：绝不 @all，仅 @ 指定值班人
    inc_p2 = {**inc_p1, "id": "INC-P2", "service": "order-api", "tier": "stateless", "alert_names": ["ContainerCrashed"]}
    rep_p2 = DiagnosisReport(summary="导入模块失败", root_cause="ModuleNotFoundError: foo", impact="接口不可用", confidence=0.92, failure_class="hard_error", manual_steps=["docker logs --tail 100 order-api"])
    assert n.send_high_alert(inc_p2, rep_p2, escalation_reason="代码硬错") is True
    fs_p2 = calls[-1][1]["card"]
    txt_p2 = all_text(fs_p2)
    assert fs_p2["header"]["template"] == "orange" and "【P2 重要】" in fs_p2["header"]["title"]["content"]
    assert '<at user_id="ou_111">' in txt_p2 and '<at user_id="all">' not in txt_p2

    # P2 未配置 open_ids 即使 at_all=True 也完全不 @ 人
    cfg_noids = _base_cfg(tmp_path, "ent_card_noids", feishu_webhook="https://open.feishu.cn/x", feishu_alert_at_all=True, feishu_oncall_open_ids=[])
    n2 = Notifier(cfg_noids)
    calls.clear()
    n2.send_high_alert(inc_p2, rep_p2)
    assert "<at " not in all_text(calls[-1][1]["card"])

    # P3 黄卡：关注提醒，不 @ 人
    inc_p3 = {**inc_p2, "id": "INC-P3", "severity": "warning", "category": "latency", "alert_names": ["ServiceSlowResponse"]}
    assert n.send_attention_notice(inc_p3, DiagnosisReport(summary="P99 延迟 2.5s", root_cause="偶发慢查询", impact="轻微变慢", failure_class="low_confidence"), reason="低优观察") is True
    fs_p3 = calls[-1][1]["card"]
    assert fs_p3["header"]["template"] == "yellow" and "【P3 关注】" in fs_p3["header"]["title"]["content"]
    assert "<at " not in all_text(fs_p3)

    # ✅ 恢复卡关联原告警级别与首次触发时间
    inc_rec = dict(inc_p1, alert_level="P1", resolved_at=now, mttr_seconds=95.0, status="resolved")
    assert n.send_recovery_notice(inc_rec, reason="探活恢复 HTTP 200", recovery_source="人工修复") is True
    fs_rec = calls[-1][1]["card"]
    txt_rec = all_text(fs_rec)
    assert fs_rec["header"]["template"] == "green" and "原告警级别" in txt_rec and "P1 紧急" in txt_rec
    assert fmt_time(now - 30) in txt_rec and "<at " not in txt_rec


def test_enterprise_pipeline_p3_suppress_and_upgrade_to_p1(tmp_path: Path):
    """端到端：warning 苗头发 P3 黄卡一次 -> 重复 warning 收敛不重复发 -> 出现严重故障信号重判并升级发 P1 红卡。"""
    from app.models import DiagnosisReport as DR

    yml = tmp_path / "ent-svc.yaml"
    yml.write_text("services:\n  - name: slow-web\n    tier: stateless\n    owner: 前端组\n", encoding="utf-8")
    app = create_app(_base_cfg(tmp_path, "p3_up", services_config_file=yml, feishu_webhook="https://open.feishu.cn/test", feishu_alert_at_all=True), enable_reconciler=False)
    fake, *_ = _make_fake_docker({"slow-web": {"running": True, "status": "running", "image": "myorg/web:1", "exposed_ports": {"80/tcp": {}}}})
    _attach_fake_docker(app, fake)
    client = TestClient(app)

    sent_calls = []

    def fake_send(url, payload, channel):
        card = payload.get("card", {})
        body_text = "".join(el.get("text", {}).get("content", "") for el in card.get("elements", []))
        sent_calls.append((card.get("header", {}).get("title", {}).get("content", ""), body_text))
        return True

    with patch.object(app.state.notifier, "_post_json", side_effect=fake_send), _llm_patch(app, recommended_action="manual_escalation", failure_class="low_confidence", confidence=0.65, summary="P99 延迟轻微升高"):
        # 1) P3 warning 触发 -> P3 黄卡
        r1 = client.post("/api/v1/alerts/webhook", json={"alerts": [{
            "status": "firing", "labels": {"alertname": "ServiceSlowResponse", "service": "slow-web", "container": "slow-web", "severity": "warning", "category": "latency"}
        }]})
        inc_id = r1.json()["created_incidents"][0]
        _wait_done(app.state.db, [inc_id])
        for _ in range(50):
            if len(sent_calls) >= 1:
                break
            time.sleep(0.1)
        inc1 = app.state.db.get_incident(inc_id)
        assert inc1["status"] == "escalated" and inc1["alert_level"] == "P3", inc1
        assert len(sent_calls) == 1 and "【P3 关注】" in sent_calls[0][0]

        # 2) 重复 P3 warning 收敛 -> 不重复推群
        client.post("/api/v1/alerts/webhook", json={"alerts": [{
            "status": "firing", "labels": {"alertname": "ServiceSlowResponse", "service": "slow-web", "container": "slow-web", "severity": "warning", "category": "latency"}
        }]})
        time.sleep(2.5)
        assert len(sent_calls) == 1, f"P3 repeated notification spam: {sent_calls}"

        # 3) 出现 critical 可用性故障信号 -> 自动升级重判 -> 发 P1 红卡（不被旧 P3 吞掉）
        with _llm_patch(app, recommended_action="manual_escalation", failure_class="crash", confidence=0.9):
            client.post("/api/v1/alerts/webhook", json={"alerts": [{
                "status": "firing", "labels": {"alertname": "ContainerCrashed", "service": "slow-web", "container": "slow-web", "severity": "critical", "category": "availability"}
            }]})
            deadline = time.time() + 15
            last = None
            while time.time() < deadline:
                last = app.state.db.get_incident(inc_id)
                if last["alert_level"] == "P1" and len(sent_calls) >= 2:
                    break
                time.sleep(0.3)
            assert last["alert_level"] == "P1" and last["status"] == "escalated", last
            assert len(sent_calls) == 2 and "【P1 紧急】" in sent_calls[-1][0]
            assert '<at user_id="all">' in sent_calls[-1][1]



