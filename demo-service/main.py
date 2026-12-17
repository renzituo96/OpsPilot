import gc
import logging
import os
import random
import threading
import time
from pathlib import Path

import psutil
from fastapi import FastAPI, HTTPException, Query, Request, Response
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [demo-service] %(message)s",
)
logger = logging.getLogger("demo-service")

CHAOS_DISK_DIR = Path(os.getenv("CHAOS_DISK_DIR", "/tmp/chaos_disk"))
CHAOS_DISK_DIR.mkdir(parents=True, exist_ok=True)
MEMORY_LIMIT_MB = float(os.getenv("MEMORY_LIMIT_MB", "256"))
CPU_LIMIT_CORES = float(os.getenv("CPU_LIMIT_CORES", "0.5"))

app = FastAPI(title="OpsPilot Demo Order Service", version="1.0.0")

# --- Prometheus 业务与资源指标 ---
HTTP_REQUESTS_TOTAL = Counter(
    "demo_http_requests_total",
    "Total HTTP requests handled by demo-service",
    ["method", "endpoint", "status"],
)
HTTP_REQUEST_DURATION = Histogram(
    "demo_http_request_duration_seconds",
    "HTTP request latency in seconds",
    ["endpoint"],
    buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0),
)
APP_CPU_PERCENT = Gauge(
    "demo_app_cpu_percent",
    "Effective container CPU utilization percentage (0-100)",
)
APP_MEMORY_BYTES = Gauge(
    "demo_app_memory_usage_bytes",
    "Current process RSS memory usage in bytes",
)
APP_MEMORY_RATIO = Gauge(
    "demo_app_memory_usage_ratio",
    "Memory usage ratio relative to container memory limit (0-1)",
)
TEMP_DISK_USAGE_BYTES = Gauge(
    "demo_temp_disk_usage_bytes",
    "Total size in bytes of files inside isolated chaos temp log directory",
)

# --- 故障注入状态（仅由独立演练脚本控制） ---
_state_lock = threading.Lock()
_cpu_stop_event = threading.Event()
_cpu_until: float = 0.0
_memory_ballast: list[bytearray] = []
_memory_until: float = 0.0
_error_rate: float = 0.0
_extra_latency_ms: int = 0
_http_chaos_until: float = 0.0
_last_reset_at: float = 0.0

_process = psutil.Process(os.getpid())
_process.cpu_percent(interval=None)


def _cpu_burn_worker(stop_event: threading.Event, end_time: float) -> None:
    x = 0.0001
    while not stop_event.is_set() and time.time() < end_time:
        for _ in range(50000):
            x = (x * 1.000001 + 0.000001) % 999999.0


def _collect_runtime_metrics_loop() -> None:
    """后台每 2 秒刷新真实进程 CPU、内存、隔离临时日志目录大小，并自动回收过期故障。"""
    global _memory_ballast, _memory_until, _error_rate, _extra_latency_ms, _http_chaos_until, _cpu_until
    while True:
        try:
            now = time.time()
            with _state_lock:
                if _memory_ballast and _memory_until and now >= _memory_until:
                    _memory_ballast.clear()
                    _memory_until = 0.0
                    gc.collect()
                    logger.info("Memory fault duration expired; released ballast memory.")

                if _http_chaos_until and now >= _http_chaos_until:
                    _error_rate = 0.0
                    _extra_latency_ms = 0
                    _http_chaos_until = 0.0
                    logger.info("HTTP 5xx/latency fault duration expired; service restored.")

                if _cpu_until and now >= _cpu_until:
                    _cpu_stop_event.set()
                    _cpu_until = 0.0
                    logger.info("CPU spike fault duration expired; burn threads stopped.")

            raw_cpu = _process.cpu_percent(interval=None)
            # 折算为相对容器 CPU 限额（默认 0.5 核）的利用率，并封顶 100%
            normalized_cpu = min(100.0, raw_cpu / max(CPU_LIMIT_CORES, 0.1))
            APP_CPU_PERCENT.set(round(normalized_cpu, 2))

            rss_bytes = _process.memory_info().rss
            APP_MEMORY_BYTES.set(rss_bytes)
            limit_bytes = MEMORY_LIMIT_MB * 1024 * 1024
            APP_MEMORY_RATIO.set(round(rss_bytes / limit_bytes, 4))

            disk_bytes = 0
            if CHAOS_DISK_DIR.exists():
                for item in CHAOS_DISK_DIR.rglob("*"):
                    if item.is_file():
                        try:
                            disk_bytes += item.stat().st_size
                        except OSError:
                            pass
            TEMP_DISK_USAGE_BYTES.set(disk_bytes)
        except Exception as exc:
            logger.warning("Runtime metric collector error: %s", exc)
        time.sleep(2)


@app.on_event("startup")
def startup_event() -> None:
    t = threading.Thread(target=_collect_runtime_metrics_loop, daemon=True)
    t.start()
    logger.info("demo-service started (mem_limit=%.0fMB, chaos_dir=%s)", MEMORY_LIMIT_MB, CHAOS_DISK_DIR)


@app.middleware("http")
async def prometheus_middleware(request: Request, call_next):
    endpoint = request.url.path
    if endpoint in ("/metrics", "/health") or endpoint.startswith("/internal/"):
        return await call_next(request)

    start = time.perf_counter()
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        return response
    finally:
        elapsed = time.perf_counter() - start
        HTTP_REQUESTS_TOTAL.labels(
            method=request.method,
            endpoint=endpoint,
            status=str(status_code),
        ).inc()
        HTTP_REQUEST_DURATION.labels(endpoint=endpoint).observe(elapsed)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "demo-service",
        "timestamp": int(time.time()),
        "last_reset_at": _last_reset_at,
    }


@app.get("/api/orders")
def list_orders():
    """模拟企业订单查询接口：正常返回订单列表，故障演练期间输出真实生产风格错误日志。"""
    with _state_lock:
        err_rate = _error_rate
        latency_ms = _extra_latency_ms

    if latency_ms > 0:
        time.sleep(latency_ms / 1000.0)

    if err_rate > 0 and random.random() < err_rate:
        trace_id = f"tr-{random.randint(100000, 999999)}"
        logger.error(
            "HTTP 500 on GET /api/orders trace_id=%s err=ConnectionPoolExhaustedError: "
            "Upstream order-db connection pool exhausted (active=50/50, wait_timeout=3000ms). "
            "Caused by slow query on table `t_orders` without index.",
            trace_id,
        )
        raise HTTPException(
            status_code=500,
            detail={
                "error": "ConnectionPoolExhaustedError",
                "trace_id": trace_id,
                "message": "Upstream order-db connection pool exhausted",
            },
        )

    return {
        "service": "demo-service",
        "count": 3,
        "orders": [
            {"id": "ORD-20261217-001", "status": "PAID", "amount": 199.0},
            {"id": "ORD-20261217-002", "status": "SHIPPED", "amount": 549.5},
            {"id": "ORD-20261217-003", "status": "COMPLETED", "amount": 89.0},
        ],
    }


@app.get("/metrics")
def metrics():
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


# --- 故障演练控制接口（供 scripts/chaos/*.sh 调用） ---


@app.post("/internal/chaos/cpu")
def trigger_cpu_spike(
    duration: int = Query(default=90, ge=5, le=600),
    workers: int = Query(default=2, ge=1, le=4),
):
    global _cpu_until
    with _state_lock:
        _cpu_stop_event.clear()
        end_time = time.time() + duration
        _cpu_until = end_time
        for idx in range(workers):
            t = threading.Thread(
                target=_cpu_burn_worker,
                args=(_cpu_stop_event, end_time),
                name=f"report-agg-worker-{idx}",
                daemon=True,
            )
            t.start()
    logger.warning(
        "CPU spike detected in module `report_aggregator`: %d worker threads saturated CPU "
        "due to unindexed full-table export loop (expected duration=%ds).",
        workers,
        duration,
    )
    return {"status": "triggered", "fault": "cpu_spike", "workers": workers, "duration": duration}


@app.post("/internal/chaos/memory")
def trigger_memory_pressure(
    mb: int = Query(default=185, ge=10, le=320),
    hold_seconds: int = Query(default=120, ge=10, le=600),
):
    global _memory_until
    logger.warning(
        "Memory leak alert in `OrderSessionCache`: unbounded in-memory cache growth detected, "
        "allocating %dMB (container limit=%.0fMB, hold=%ds).",
        mb,
        MEMORY_LIMIT_MB,
        hold_seconds,
    )
    with _state_lock:
        chunk = bytearray(mb * 1024 * 1024)
        # 按页写入确保真实占用物理 RSS 内存
        for i in range(0, len(chunk), 4096):
            chunk[i] = 1
        _memory_ballast.append(chunk)
        _memory_until = time.time() + hold_seconds

    rss_mb = round(_process.memory_info().rss / (1024 * 1024), 1)
    return {
        "status": "triggered",
        "fault": "memory_pressure",
        "allocated_mb": mb,
        "current_rss_mb": rss_mb,
        "hold_seconds": hold_seconds,
    }


@app.post("/internal/chaos/http5xx")
def trigger_http_5xx(
    rate: float = Query(default=0.85, ge=0.0, le=1.0),
    latency_ms: int = Query(default=1200, ge=0, le=5000),
    duration: int = Query(default=90, ge=5, le=600),
):
    global _error_rate, _extra_latency_ms, _http_chaos_until
    with _state_lock:
        _error_rate = rate
        _extra_latency_ms = latency_ms
        _http_chaos_until = time.time() + duration
    logger.error(
        "Upstream dependency degradation: order-db connection pool saturation triggered "
        "(error_rate=%.2f, extra_latency=%dms, duration=%ds).",
        rate,
        latency_ms,
        duration,
    )
    return {
        "status": "triggered",
        "fault": "http_5xx",
        "rate": rate,
        "latency_ms": latency_ms,
        "duration": duration,
    }


@app.post("/internal/chaos/reset")
def reset_all_chaos():
    global _cpu_until, _memory_until, _error_rate, _extra_latency_ms, _http_chaos_until, _last_reset_at
    with _state_lock:
        _cpu_stop_event.set()
        _cpu_until = 0.0
        _memory_ballast.clear()
        _memory_until = 0.0
        _error_rate = 0.0
        _extra_latency_ms = 0
        _http_chaos_until = 0.0
        _last_reset_at = time.time()
    gc.collect()
    logger.info("All active chaos faults have been reset cleanly.")
    return {"status": "reset", "message": "All demo-service chaos states cleared"}
