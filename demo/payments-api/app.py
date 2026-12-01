"""A small payments API to break on purpose.

It exposes Prometheus metrics, ships its logs straight to Loki, and has a chaos switch:

  POST /chaos/db_pool        pool shrunk to 2 connections -> ~35% of payments fail with 500
  POST /chaos/slow_upstream  card network slows down -> p95 latency > 1s, some timeouts
  POST /chaos/none           healthy again
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import random
import time
import uuid
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, HTTPException, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

SERVICE = "payments-api"
LOKI_URL = os.environ.get("LOKI_URL", "")
MODES = {"none", "db_pool", "slow_upstream"}

REQUESTS = Counter("http_requests_total", "HTTP requests", ["service", "route", "status"])
LATENCY = Histogram(
    "http_request_duration_seconds",
    "Request latency",
    ["service", "route"],
    buckets=(0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 5),
)
ERRORS = Counter("app_errors_total", "Application errors", ["service", "reason"])
POOL = Gauge("app_pool_in_use_ratio", "Share of pool connections in use", ["service", "pool"])

state = {"mode": os.environ.get("CHAOS_MODE", "none")}
log_queue: asyncio.Queue[tuple[str, str]] = asyncio.Queue(maxsize=10_000)
stdout = logging.getLogger(SERVICE)
logging.basicConfig(level=logging.INFO, format="%(message)s")


def emit(level: str, message: str, **fields) -> None:
    line = json.dumps({"level": level, "msg": message, **fields})
    stdout.info(line)
    try:
        log_queue.put_nowait((level, line))
    except asyncio.QueueFull:
        pass


async def ship_logs() -> None:
    """Batch log lines to Loki's push API once a second."""
    async with httpx.AsyncClient(timeout=5) as client:
        while True:
            await asyncio.sleep(1)
            batch: dict[str, list[list[str]]] = {}
            while not log_queue.empty():
                level, line = log_queue.get_nowait()
                batch.setdefault(level, []).append([str(time.time_ns()), line])
            if not batch or not LOKI_URL:
                continue
            streams = [
                {"stream": {"service": SERVICE, "level": lvl}, "values": vals} for lvl, vals in batch.items()
            ]
            try:
                await client.post(f"{LOKI_URL}/loki/api/v1/push", json={"streams": streams})
            except httpx.HTTPError as exc:
                stdout.warning("loki push failed: %s", exc)


@asynccontextmanager
async def lifespan(_: FastAPI):
    shipper = asyncio.create_task(ship_logs())
    emit("info", "payments-api started", version=os.environ.get("APP_VERSION", "1.4.1"))
    yield
    shipper.cancel()


app = FastAPI(lifespan=lifespan)


@app.post("/pay")
async def pay(amount: float = 25.0) -> dict:
    started = time.perf_counter()
    payment_id = str(uuid.uuid4())
    status = 200
    try:
        mode = state["mode"]
        if mode == "db_pool":
            POOL.labels(SERVICE, "postgres").set(1.0)
            await asyncio.sleep(random.uniform(0.05, 0.4))
            if random.random() < 0.35:
                ERRORS.labels(SERVICE, "db_pool_exhausted").inc()
                emit(
                    "error",
                    "could not acquire connection: pool exhausted (size=2, waiting=17) after 5000ms",
                    payment_id=payment_id,
                    pool="postgres",
                )
                status = 500
                raise HTTPException(500, "database unavailable")
        elif mode == "slow_upstream":
            POOL.labels(SERVICE, "postgres").set(random.uniform(0.2, 0.4))
            delay = random.uniform(0.6, 2.5)
            await asyncio.sleep(delay)
            if delay > 2.0:
                ERRORS.labels(SERVICE, "upstream_timeout").inc()
                emit(
                    "error",
                    "card network authorisation timed out after 2000ms",
                    payment_id=payment_id,
                    upstream="card-network",
                )
                status = 504
                raise HTTPException(504, "upstream timeout")
        else:
            POOL.labels(SERVICE, "postgres").set(random.uniform(0.1, 0.3))
            await asyncio.sleep(random.uniform(0.01, 0.06))

        if random.random() < 0.02:
            emit("warn", "card declined by issuer", payment_id=payment_id, code="05")
        return {"payment_id": payment_id, "status": "authorised", "amount": amount}
    finally:
        REQUESTS.labels(SERVICE, "/pay", str(status)).inc()
        LATENCY.labels(SERVICE, "/pay").observe(time.perf_counter() - started)


@app.post("/chaos/{mode}")
async def chaos(mode: str) -> dict:
    if mode not in MODES:
        raise HTTPException(400, f"mode must be one of {sorted(MODES)}")
    state["mode"] = mode
    emit("info", f"chaos mode set to {mode}")
    return state


@app.get("/healthz")
async def healthz() -> dict:
    return {"status": "ok", **state}


@app.get("/metrics")
async def metrics() -> Response:
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
