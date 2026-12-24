import json
import logging
import os
import socket
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import yaml

from app.config import Settings
from app.core.docker_watcher import (
    COMMON_HTTP_PORTS,
    extract_container_endpoints,
    get_self_network_context,
    inspect_container_summary,
    probe_endpoint,
    run_multi_strategy_probe,
)
from app.core.risk import (
    TIER_CRITICAL,
    TIER_SELF,
    TIER_STATEFUL,
    TIER_STATELESS,
    classify_container_tier,
)
from app.db.database import Database

logger = logging.getLogger("opspilot.discovery")


def host_is_local(ep: dict[str, Any], container_ips: set[str], name: str) -> bool:
    return str(ep.get("host") or "") == name or str(ep.get("host") or "") in container_ips


class ServiceDiscovery:
    """统一服务接入注册中心：以 config/services.yaml 作为唯一业务配置来源（业务零修改），配合自动发现、跨网动态可达、Prometheus FileSD 同步与体检。"""

    def __init__(self, cfg: Settings, db: Database, docker_client: Any = None):
        self.cfg = cfg
        self.db = db
        self._docker_client = docker_client
        self._lock = threading.RLock()
        self._catalog_sig: tuple[int, int] = (-1, -1)
        self._catalog_by_name: dict[str, dict[str, Any]] = {}
        self._catalog_by_container: dict[str, dict[str, Any]] = {}
        self._net_driver_cache: dict[str, str] = {}
        self._ensured_net_attach: set[tuple[str, str]] = set()
        self._self_container_id: str | None = None
        self._origin_net_names: set[str] = set()
        self._origin_captured: bool = False
        self._self_net_names: set[str] = set()
        self._bb_net_names: set[str] = set()
        self._protocol_hints: dict[tuple[str, int], str] = {}
        self._last_external_names: set[str] = set()
        self._last_result: dict[str, Any] = {"services": [], "synced_at": 0.0, "filesd": {}}

    def _get_docker(self):
        if self._docker_client is not None:
            return self._docker_client
        try:
            import docker

            self._docker_client = docker.from_env(timeout=20)
        except Exception:
            return None
        return self._docker_client

    # --- 服务目录 (services.yaml) ---

    def _reload_catalog_if_needed(self) -> None:
        path = Path(self.cfg.services_config_file)
        if not path.exists():
            self._catalog_sig = (-1, -1)
            self._catalog_by_name = {}
            self._catalog_by_container = {}
            return
        try:
            st = path.stat()
            sig = (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return
        if sig == self._catalog_sig:
            return

        by_name: dict[str, dict[str, Any]] = {}
        by_container: dict[str, dict[str, Any]] = {}
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            items: list[dict[str, Any]] = []
            if isinstance(raw, list):
                items = [x for x in raw if isinstance(x, dict)]
            elif isinstance(raw, dict):
                svc_block = raw.get("services", raw)
                if isinstance(svc_block, list):
                    items = [x for x in svc_block if isinstance(x, dict)]
                elif isinstance(svc_block, dict):
                    for k, v in svc_block.items():
                        if isinstance(v, dict):
                            merged = {"name": str(k), **v}
                            items.append(merged)
            for item in items:
                name = str(item.get("name") or item.get("container") or "").strip()
                if not name:
                    continue
                norm = dict(item)
                norm["name"] = name
                by_name[name] = norm
                container = str(item.get("container") or "").strip()
                if container:
                    by_container[container] = norm
        except Exception as exc:
            logger.warning("解析服务目录 %s 失败（保持上一份有效配置）: %s", path, exc)
            return

        with self._lock:
            self._catalog_sig = sig
            self._catalog_by_name = by_name
            self._catalog_by_container = by_container

    def get_yaml_entry(self, container_name: str, labels: dict[str, str] | None = None) -> dict[str, Any]:
        self._reload_catalog_if_needed()
        labels = labels or {}
        compose_svc = str(labels.get("com.docker.compose.service") or "")
        with self._lock:
            return dict(
                self._catalog_by_container.get(container_name)
                or self._catalog_by_name.get(container_name)
                or (self._catalog_by_name.get(compose_svc) if compose_svc else None)
                or {}
            )

    def yaml_entries(self) -> list[dict[str, Any]]:
        self._reload_catalog_if_needed()
        with self._lock:
            return [dict(v) for v in self._catalog_by_name.values()]

    @staticmethod
    def _as_bool(value: Any, default: bool = True) -> bool:
        if value is None:
            return default
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("1", "true", "yes", "on")

    def resolve_container_config(
        self,
        container_name: str,
        *,
        labels: dict[str, str] | None = None,
        image: str = "",
        attrs: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """唯一业务配置来源：config/services.yaml。业务容器无需贴任何 opspilot.* 标签（仅读取标准 Compose 服务名做目录匹配）。"""
        yml = self.get_yaml_entry(container_name, labels or {})
        managed = self._as_bool(yml.get("managed"), default=True)
        yml_tier = str(yml.get("tier") or "").strip().lower()
        tier = classify_container_tier(
            container_name,
            image=image,
            labels=labels,
            tier_override=yml_tier if yml_tier in (TIER_STATELESS, TIER_STATEFUL, TIER_CRITICAL) else "",
        )
        if tier == TIER_SELF:
            managed = False

        raw_port = yml.get("probe_port") or 0
        try:
            probe_port = int(str(raw_port).strip()) if str(raw_port).strip() else 0
        except ValueError:
            probe_port = 0

        return {
            "managed": managed,
            "tier": tier,
            "owner": str(yml.get("owner") or "").strip(),
            "probe_url": str(yml.get("probe_url") or "").strip(),
            "probe_port": probe_port if probe_port > 0 else 0,
            "log_exclude": str(yml.get("log_exclude") or "").strip(),
        }

    def record_probe_protocol(self, host: str, port: int, result: dict[str, Any]) -> None:
        """根据真实探测结果记录端点协议，供 FileSD 将非 HTTP 端口留在 TCP、确认的 HTTP 非标端口纳入 HTTP 黑盒。"""
        if not host or int(port or 0) <= 0:
            return
        proto = str(result.get("protocol") or "").lower()
        if result.get("status_code") is not None or proto in ("http", "https"):
            self._protocol_hints[(str(host), int(port))] = "http"
        elif result.get("ok") and proto in ("tcp", "tcp-fallback"):
            self._protocol_hints[(str(host), int(port))] = "tcp"

    # --- 网络自动可达接入（仅将 OpsPilot 自身与 Blackbox 接入业务所在 bridge 网络，绝不修改业务容器） ---

    def _network_driver(self, client: Any, net_id: str, net_name: str) -> str:
        if net_id in self._net_driver_cache:
            return self._net_driver_cache[net_id]
        driver = "bridge"
        try:
            net = client.networks.get(net_id or net_name)
            net.reload()
            driver = str((net.attrs or {}).get("Driver") or "bridge").lower()
            net_id = net.id or net_id
        except Exception:
            return "unknown"
        if net_id:
            self._net_driver_cache[net_id] = driver
        return driver

    def ensure_network_access(self, client: Any, raw_containers: list[Any]) -> None:
        if not self.cfg.docker_auto_join_networks or client is None:
            return
        with self._lock:
            try:
                me = client.containers.get(socket.gethostname().strip())
                self._self_container_id = me.id
            except Exception:
                self._self_container_id = None

            bb_client_obj = None
            bb_id = None
            for bb_name in (self.cfg.blackbox_container_name, "opspilot-blackbox", "blackbox-exporter"):
                if not bb_name:
                    continue
                try:
                    bb_client_obj = client.containers.get(bb_name)
                    bb_client_obj.reload()
                    bb_id = bb_client_obj.id
                    break
                except Exception:
                    continue

            if not self._self_net_names:
                if self._self_container_id:
                    try:
                        self._self_net_names = set((((me.attrs or {}).get("NetworkSettings") or {}).get("Networks")) or {})
                    except Exception:
                        self._self_net_names = set()
                if bb_client_obj is not None:
                    try:
                        self._bb_net_names = set((((bb_client_obj.attrs or {}).get("NetworkSettings") or {}).get("Networks")) or {})
                    except Exception:
                        self._bb_net_names = set()
            my_nets = self._self_net_names
            bb_nets = self._bb_net_names
            if not self._origin_captured:
                self._origin_net_names = set(my_nets)
                self._origin_captured = True

            # 收集所有纳管业务容器所在的网络
            candidate_networks: dict[str, tuple[str, str]] = {}
            for c in raw_containers:
                try:
                    attrs = getattr(c, "attrs", None) or {}
                    name = str(getattr(c, "name", "") or attrs.get("Name", "")).lstrip("/")
                    cfg_block = attrs.get("Config") or {}
                    labels = cfg_block.get("Labels") if isinstance(cfg_block.get("Labels"), dict) else {}
                    svc = self.resolve_container_config(
                        name, labels=labels, image=str(cfg_block.get("Image") or ""), attrs=attrs
                    )
                    if not svc["managed"] or svc["tier"] == TIER_SELF:
                        continue
                    nets = ((attrs.get("NetworkSettings") or {}).get("Networks")) or {}
                    for net_name, nc in nets.items():
                        if net_name in ("host", "none", "bridge"):
                            continue
                        net_id = str((nc or {}).get("NetworkID") or "")
                        if net_name and net_name not in candidate_networks:
                            candidate_networks[net_name] = (net_id, net_name)
                except Exception:
                    continue

            attached_any = False
            for net_name, (net_id, _) in candidate_networks.items():
                driver = self._network_driver(client, net_id, net_name)
                if driver != "bridge":
                    continue
                try:
                    net_obj = client.networks.get(net_id or net_name)
                    net_id = net_obj.id or net_id or net_name

                    if (
                        self._self_container_id
                        and net_name not in my_nets
                        and (net_id, self._self_container_id) not in self._ensured_net_attach
                    ):
                        net_obj.connect(self._self_container_id)
                        self._ensured_net_attach.add((net_id, self._self_container_id))
                        my_nets.add(net_name)
                        attached_any = True
                        logger.info("OpsPilot 后端已自动接入业务网络 %s（打通跨网/127.0.0.1 容器探活）", net_name)

                    if (
                        bb_id
                        and net_name not in bb_nets
                        and (net_id, bb_id) not in self._ensured_net_attach
                    ):
                        net_obj.connect(bb_id)
                        self._ensured_net_attach.add((net_id, bb_id))
                        bb_nets.add(net_name)
                        attached_any = True
                        logger.info("Blackbox 已自动接入业务网络 %s（FileSD 黑盒探测可达）", net_name)
                except Exception as exc:
                    msg = str(exc)
                    if "already exists" in msg.lower() or "already connected" in msg.lower():
                        if self._self_container_id:
                            self._ensured_net_attach.add((net_id or net_name, self._self_container_id))
                        if bb_id:
                            self._ensured_net_attach.add((net_id or net_name, bb_id))
                    else:
                        logger.debug("自动接入网络 %s 跳过: %s", net_name, exc)

            # 回收 OpsPilot 自动加入但当前已无纳管业务容器的业务网络（仅清理非原始网络的自动挂载）
            candidate_names = set(candidate_networks.keys())
            for stale_net in list((my_nets | bb_nets) - self._origin_net_names - candidate_names):
                if stale_net in ("host", "none", "bridge"):
                    continue
                try:
                    net_obj = client.networks.get(stale_net)
                    disconnect_fn = getattr(net_obj, "disconnect", None)
                    if callable(disconnect_fn):
                        if self._self_container_id and stale_net in my_nets:
                            disconnect_fn(self._self_container_id, force=True)
                            my_nets.discard(stale_net)
                            self._ensured_net_attach.discard((getattr(net_obj, "id", "") or stale_net, self._self_container_id))
                        if bb_id and stale_net in bb_nets:
                            disconnect_fn(bb_id, force=True)
                            bb_nets.discard(stale_net)
                        logger.info("业务网络 %s 已无纳管业务容器，已自动解绑 OpsPilot/Blackbox 网络挂载", stale_net)
                except Exception as exc:
                    logger.debug("自动解绑业务网络 %s 跳过: %s", stale_net, exc)
            _ = attached_any

    # --- 发现 + 探活体检 + FileSD 同步 ---

    @staticmethod
    def _rewrite_url_host_for_filesd(
        url: str, container_name: str, preferred_ip: str, container_ips: set[str] | None = None
    ) -> str:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        known_local = host == container_name or host in (container_ips or set())
        # 仅当 URL 主机是本容器名或本容器 IP 时替换为可达容器 IP；外部域名/IP/网关地址原样保留
        if known_local and preferred_ip:
            netloc = f"{preferred_ip}:{parsed.port}" if parsed.port else preferred_ip
            return urlunparse((parsed.scheme, netloc, parsed.path or "/", parsed.params, parsed.query, parsed.fragment))
        return url

    def _build_filesd_targets(
        self,
        svc_rec: dict[str, Any],
        attrs: dict[str, Any],
        shared_nets: set[str],
        host_gw: str | None,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        http_items: list[dict[str, Any]] = []
        tcp_items: list[dict[str, Any]] = []
        name = svc_rec["container"]
        if not svc_rec["managed"] or svc_rec["tier"] == TIER_SELF or not svc_rec.get("running", True):
            return http_items, tcp_items

        labels_out = {
            "service": name,
            "container": name,
            "env": "production",
        }
        if svc_rec.get("tier"):
            labels_out["tier"] = svc_rec["tier"]
        if svc_rec.get("owner"):
            labels_out["owner"] = svc_rec["owner"]

        networks = ((attrs.get("NetworkSettings") or {}).get("Networks")) or {}
        container_ips = {
            str((nc or {}).get("IPAddress") or "").strip()
            for nc in networks.values()
            if str((nc or {}).get("IPAddress") or "").strip()
        }
        preferred_ip = ""
        for net_name, nc in networks.items():
            ip = str((nc or {}).get("IPAddress") or "").strip()
            if ip and net_name in shared_nets:
                preferred_ip = ip
                break
        if not preferred_ip and container_ips:
            preferred_ip = sorted(container_ips)[0]

        endpoints = extract_container_endpoints(
            attrs,
            service_type="stateless" if svc_rec["tier"] == TIER_STATELESS else "stateful",
            tier=svc_rec["tier"],
            shared_networks=shared_nets,
            host_gateway_ip=host_gw,
            probe_url=svc_rec.get("probe_url") or "",
            probe_port=int(svc_rec.get("probe_port") or 0),
        )

        seen_ports: set[int] = set()
        for ep in endpoints:
            port = int(ep.get("port") or 0)
            if port in seen_ports:
                continue
            raw_scheme = ep.get("scheme", "tcp")
            if ep.get("explicit") and svc_rec.get("probe_url"):
                scheme = raw_scheme
                url = str(ep["url"])
                target = (
                    self._rewrite_url_host_for_filesd(url, name, preferred_ip, container_ips)
                    if scheme in ("http", "https")
                    else f"{preferred_ip if host_is_local(ep, container_ips, name) else ep['host']}:{port}"
                )
            else:
                # 非 probe_url 端口：白名单 HTTP 端口默认 HTTP；非标端口未确认协议前先用 TCP 保底，
                # 待 Watcher 主动探活确认协议后再按真实协议分流，避免对裸 TCP 服务误发 HTTP 探测
                hint = self._protocol_hints.get((str(ep.get("host") or ""), port))
                if raw_scheme in ("http", "https"):
                    if port in COMMON_HTTP_PORTS:
                        file_scheme = "http"
                    elif hint == "http":
                        file_scheme = "http"
                    else:
                        file_scheme = "tcp"
                else:
                    file_scheme = "tcp"
                scheme = file_scheme
                if not ep.get("direct") and preferred_ip:
                    continue
                target = str(ep["url"]) if scheme in ("http", "https") else f"{ep['host']}:{port}"

            seen_ports.add(port)
            if scheme in ("http", "https"):
                http_items.append({"targets": [target], "labels": labels_out})
            else:
                tcp_items.append({"targets": [target], "labels": labels_out})
            if len(seen_ports) >= 3:
                break
        return http_items, tcp_items

    def _write_filesd(self, http_items: list[dict[str, Any]], tcp_items: list[dict[str, Any]]) -> dict[str, Any]:
        tdir = Path(self.cfg.targets_dir)
        tdir.mkdir(parents=True, exist_ok=True)
        http_path = tdir / "targets_http.json"
        tcp_path = tdir / "targets_tcp.json"
        now = time.time()
        try:
            for path, items in ((http_path, http_items), (tcp_path, tcp_items)):
                tmp_path = path.with_suffix(".json.tmp")
                tmp_path.write_text(json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8")
                os.replace(tmp_path, path)
            return {
                "ok": True,
                "http_groups": len(http_items),
                "tcp_groups": len(tcp_items),
                "http_targets": sum(len(x["targets"]) for x in http_items),
                "tcp_targets": sum(len(x["targets"]) for x in tcp_items),
                "synced_at": now,
                "error": "",
            }
        except Exception as exc:
            logger.warning("写入 Prometheus FileSD 目标文件失败: %s", exc)
            return {"ok": False, "synced_at": now, "error": str(exc)}

    def discover_and_sync(self, *, probe: bool = True, attach_networks: bool = True) -> dict[str, Any]:
        client = self._get_docker()
        if client is None:
            fs = self._write_filesd([], [])
            return {
                "services": [], "managed_count": 0, "docker_available": False,
                "synced_at": time.time(), "filesd": fs,
            }

        try:
            raw_containers = client.containers.list(all=True)
        except Exception as exc:
            return {
                "services": self._last_result.get("services", []),
                "docker_available": False,
                "error": str(exc),
                "synced_at": time.time(),
                "filesd": self._last_result.get("filesd", {}),
            }

        if attach_networks:
            try:
                self.ensure_network_access(client, raw_containers)
            except Exception as exc:
                logger.debug("动态网络接入异常（不影响基础巡检）: %s", exc)

        shared_nets, host_gw = get_self_network_context(client)
        http_items: list[dict[str, Any]] = []
        tcp_items: list[dict[str, Any]] = []
        services: list[dict[str, Any]] = []
        managed_count = 0
        matched_yaml_names: set[str] = set()

        for c_obj in raw_containers:
            try:
                info = inspect_container_summary(c_obj)
            except Exception:
                continue
            attrs = info.pop("_attrs", {})
            name = info["container"]
            labels = info.get("labels") or {}
            yml_hit = self.get_yaml_entry(name, labels)
            if yml_hit.get("name"):
                matched_yaml_names.add(str(yml_hit["name"]))

            svc = self.resolve_container_config(name, labels=labels, image=info.get("image", ""), attrs=attrs)
            tier = svc["tier"]
            info["tier"] = tier
            info["owner"] = svc["owner"]
            info["service_type"] = (
                TIER_SELF if tier == TIER_SELF else ("stateful" if tier in (TIER_STATEFUL, TIER_CRITICAL) else TIER_STATELESS)
            )

            is_managed_business = bool(svc["managed"] and tier != TIER_SELF)
            if is_managed_business:
                managed_count += 1
                h, t = self._build_filesd_targets(
                    {"container": name, "running": info["running"], **svc}, attrs, shared_nets, host_gw
                )
                http_items.extend(h)
                tcp_items.extend(t)

            probe_res: dict[str, Any] = {"ok": None, "strategy": "skipped", "primary": {}}
            if probe and is_managed_business:
                if info["running"]:
                    try:
                        probe_res = run_multi_strategy_probe(
                            attrs,
                            info,
                            shared_networks=shared_nets,
                            host_gateway_ip=host_gw,
                            probe_url=svc["probe_url"],
                            probe_port=int(svc.get("probe_port") or 0),
                            timeout=2.0,
                        )
                        if probe_res.get("strategy") == "port_probe" and not probe_res.get("endpoints"):
                            probe_res = {**probe_res, "ok": None, "strategy": "no_endpoint_detected"}
                        else:
                            res_list = probe_res.get("results") or []
                            ep_list = probe_res.get("endpoints") or []
                            for r_i, res_i in enumerate(res_list):
                                ep_i = ep_list[r_i] if r_i < len(ep_list) else {}
                                self.record_probe_protocol(str(ep_i.get("host") or ""), int(ep_i.get("port") or 0), res_i)
                    except Exception as exc:
                        probe_res = {"ok": False, "strategy": "error", "primary": {"error": str(exc)}}
                else:
                    probe_res = {
                        "ok": False,
                        "strategy": "container_stopped",
                        "primary": {"ok": False, "error": f"容器状态为 {info['status']}，未在运行"},
                    }

            filesd_synced = False
            if is_managed_business:
                filesd_synced = any(
                    grp.get("labels", {}).get("service") == name
                    for grp in (http_items + tcp_items)
                )

            if not svc["managed"]:
                check_status = "SELF_PROTECTED" if tier == TIER_SELF else "IGNORED"
            elif not info["running"]:
                check_status = "CONTAINER_DOWN"
            elif probe and probe_res.get("ok") is False:
                check_status = "PROBE_FAIL"
            elif not filesd_synced and not info.get("health"):
                check_status = "NO_FILESD_TARGET"
            else:
                check_status = "OK"

            primary = probe_res.get("primary") or {}
            services.append(
                {
                    "service": name,
                    "container": name,
                    "image": info.get("image", ""),
                    "external": False,
                    "managed": svc["managed"],
                    "tier": tier,
                    "owner": svc.get("owner") or "",
                    "status": info.get("status"),
                    "running": info.get("running"),
                    "health": info.get("health") or "",
                    "restart_count": info.get("restart_count", 0),
                    "probe_url": svc.get("probe_url") or "",
                    "probe_port": svc.get("probe_port") or 0,
                    "probe_ok": probe_res.get("ok"),
                    "probe_strategy": probe_res.get("strategy"),
                    "probe_latency_ms": primary.get("latency_ms"),
                    "probe_http_status": primary.get("status_code"),
                    "probe_error": primary.get("error") or "",
                    "prometheus_synced": filesd_synced,
                    "check_status": check_status,
                }
            )

        ext_h, ext_services = self._build_external_entries(matched_yaml_names, probe=probe)
        http_items.extend(ext_h)
        for s in ext_services:
            if s["managed"]:
                managed_count += 1
            services.append(s)

        fs = self._write_filesd(http_items, tcp_items)
        self.db.set_state("managed_services_count", str(managed_count))
        services.sort(key=lambda x: (not x["managed"], x["tier"] == TIER_SELF, x["service"]))
        result = {
            "services": services,
            "managed_count": managed_count,
            "docker_available": True,
            "synced_at": time.time(),
            "filesd": fs,
        }
        self._last_result = result
        return result

    def _build_external_entries(
        self, matched_yaml_names: set[str], *, probe: bool
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        http_items: list[dict[str, Any]] = []
        records: list[dict[str, Any]] = []
        for entry in self.yaml_entries():
            ext_name = str(entry.get("name") or "").strip()
            if not ext_name or ext_name in matched_yaml_names:
                continue
            probe_url = str(entry.get("probe_url") or "").strip()
            if not probe_url:
                continue
            managed = self._as_bool(entry.get("managed"), default=True)
            yml_tier = str(entry.get("tier") or "stateless").strip().lower()
            tier = yml_tier if yml_tier in (TIER_STATELESS, TIER_STATEFUL, TIER_CRITICAL) else TIER_STATELESS
            owner = str(entry.get("owner") or "").strip()

            if managed:
                labels_out: dict[str, str] = {"service": ext_name, "env": "production", "tier": tier, "external": "true"}
                if owner:
                    labels_out["owner"] = owner
                http_items.append({"targets": [probe_url], "labels": labels_out})

            primary: dict[str, Any] = {}
            probe_ok = None
            if probe and managed:
                parsed = urlparse(probe_url)
                scheme = (parsed.scheme or "http").lower()
                port = parsed.port or (443 if scheme == "https" else 80)
                path = parsed.path or "/"
                if parsed.query:
                    path = f"{path}?{parsed.query}"
                primary = probe_endpoint(
                    host=parsed.hostname or "", port=int(port), scheme=scheme, path=path, timeout=2.0
                )
                probe_ok = bool(primary.get("ok"))

            records.append(
                {
                    "service": ext_name,
                    "container": "",
                    "image": "external-url",
                    "external": True,
                    "managed": managed,
                    "tier": tier,
                    "owner": owner,
                    "status": "external",
                    "running": True if managed else None,
                    "health": "",
                    "restart_count": 0,
                    "probe_url": probe_url,
                    "probe_port": 0,
                    "probe_ok": probe_ok,
                    "probe_strategy": "probe_url",
                    "probe_latency_ms": primary.get("latency_ms"),
                    "probe_http_status": primary.get("status_code"),
                    "probe_error": primary.get("error") or "",
                    "prometheus_synced": managed,
                    "check_status": ("IGNORED" if not managed else ("PROBE_FAIL" if probe and probe_ok is False else "OK")),
                }
            )
        self._last_external_names = {str(r["service"]) for r in records if r.get("managed")}
        return http_items, records

    def is_external_service(self, name: str) -> bool:
        if not name:
            return False
        if name in self._last_external_names:
            return True
        local_names = {s.get("service") for s in (self._last_result.get("services") or []) if not s.get("external")}
        if name in local_names:
            return False
        yml = self.get_yaml_entry(name)
        return bool(yml and str(yml.get("name") or "") == name and yml.get("probe_url") and not yml.get("container"))

    def get_cached_services(self) -> dict[str, Any]:
        return self._last_result

    def enrich_alert_labels(self, labels: dict[str, str]) -> dict[str, str]:
        """为 Alertmanager 告警补齐 owner / tier 标签（与 DockerWatcher 标签规范对齐）。"""
        out = dict(labels)
        container = str(out.get("container") or out.get("name") or "")
        service = str(out.get("service") or container or out.get("job") or "")
        if container:
            yml = self.get_yaml_entry(container)
            if not out.get("owner"):
                out["owner"] = str(yml.get("owner") or "")
            if not out.get("tier"):
                t = str(yml.get("tier") or "")
                out["tier"] = t if t else ""
        if service and not container and service != "cloud-host":
            yml = self.get_yaml_entry(service)
            if yml and not out.get("owner"):
                out["owner"] = str(yml.get("owner") or "")
            if yml and not out.get("tier") and str(yml.get("tier") or ""):
                out["tier"] = str(yml["tier"])
        return out
