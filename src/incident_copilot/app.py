"""HTTP entry points: Alertmanager and GitHub webhooks, health and Prometheus metrics."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Header, HTTPException, Request, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from .analyzer import Analyzer, ClaudeAnalyzer, OfflineAnalyzer
from .collectors import (
    DeployLog,
    GitHubCollector,
    LokiCollector,
    PrometheusCollector,
    deploy_from_webhook,
    verify_signature,
)
from .config import Settings
from .models import AlertmanagerPayload
from .notify import ConsoleNotifier, Notifier, SlackNotifier
from .pipeline import IncidentPipeline

log = logging.getLogger(__name__)


def build_analyzer(settings: Settings) -> Analyzer:
    if settings.analyzer == "offline":
        return OfflineAnalyzer()
    return ClaudeAnalyzer(
        model=settings.claude_model,
        effort=settings.claude_effort,
        max_tokens=settings.claude_max_tokens,
        timeout_seconds=settings.claude_timeout_seconds,
    )


def build_notifier(settings: Settings) -> Notifier:
    if settings.slack_enabled:
        return SlackNotifier(settings.slack_bot_token, settings.slack_channel)
    return ConsoleNotifier()


def build_pipeline(settings: Settings, http: httpx.AsyncClient, deploy_log: DeployLog) -> IncidentPipeline:
    return IncidentPipeline(
        settings=settings,
        analyzer=build_analyzer(settings),
        notifier=build_notifier(settings),
        prometheus=PrometheusCollector(settings.prometheus_url, http) if settings.prometheus_url else None,
        loki=LokiCollector(settings.loki_url, http, settings.max_log_lines) if settings.loki_url else None,
        github=GitHubCollector(http, deploy_log, settings.github_token, settings.github_repos),
    )


def _log_failure(task: asyncio.Task) -> None:
    if not task.cancelled() and task.exception():
        log.error("pipeline failed", exc_info=task.exception())


def create_app(
    settings: Settings | None = None,
    pipeline: IncidentPipeline | None = None,
    deploy_log: DeployLog | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    deploy_log = deploy_log or DeployLog()
    tasks: set[asyncio.Task] = set()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        async with httpx.AsyncClient(timeout=10.0) as http:
            app.state.pipeline = pipeline or build_pipeline(settings, http, deploy_log)
            p = app.state.pipeline
            log.info(
                "incident-copilot ready: analyzer=%s notifier=%s sources=%s",
                p.analyzer.name,
                p.notifier.name,
                [n for n, c in (("prometheus", p.prometheus), ("loki", p.loki), ("github", p.github)) if c],
            )
            yield
            # Let in-flight analyses finish before the HTTP client closes.
            if tasks:
                await asyncio.wait(tasks, timeout=60)

    app = FastAPI(title="Incident Copilot", lifespan=lifespan)
    app.state.deploy_log = deploy_log

    def run_in_background(coro) -> None:
        task = asyncio.create_task(coro)
        tasks.add(task)
        task.add_done_callback(tasks.discard)
        task.add_done_callback(_log_failure)

    @app.post("/webhooks/alertmanager", status_code=202)
    async def alertmanager(payload: AlertmanagerPayload, request: Request) -> dict:
        # Answer Alertmanager at once (it retries slow receivers); the work runs in background.
        received = time.perf_counter()
        p: IncidentPipeline = request.app.state.pipeline
        accepted = []
        for alert in payload.alerts:
            if p.should_handle(alert):
                run_in_background(p.handle(alert, received_at=received))
                accepted.append(alert.name)
        return {"accepted": accepted, "skipped": len(payload.alerts) - len(accepted)}

    @app.post("/webhooks/github", status_code=202)
    async def github(
        request: Request,
        x_github_event: str = Header(default=""),
        x_hub_signature_256: str | None = Header(default=None),
    ) -> dict:
        body = await request.body()
        if not settings.github_webhook_secret:
            raise HTTPException(503, "GITHUB_WEBHOOK_SECRET is not configured")
        if not verify_signature(settings.github_webhook_secret, body, x_hub_signature_256):
            raise HTTPException(401, "invalid signature")
        if x_github_event == "ping":
            return {"ok": True}
        deploy = deploy_from_webhook(x_github_event, json.loads(body))
        if deploy:
            deploy_log.add(deploy)
        return {"recorded": bool(deploy)}

    @app.get("/healthz")
    async def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/metrics")
    async def metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    return app
