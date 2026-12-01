"""alert -> gather evidence (in parallel) -> analyse -> notify -> postmortem draft."""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC, datetime, timedelta

from prometheus_client import Counter, Histogram

from .analyzer import AnalysisError, Analyzer
from .collectors import GitHubCollector, LokiCollector, PrometheusCollector
from .config import Settings
from .models import Alert, AnalysisResult, IncidentContext
from .notify import Notifier
from .postmortem import render_postmortem, save_postmortem

log = logging.getLogger(__name__)

INCIDENTS = Counter("copilot_incidents_total", "Alerts analysed", ["outcome"])
DUPLICATES = Counter("copilot_duplicate_alerts_total", "Alerts skipped as already analysed")
COLLECTOR_ERRORS = Counter("copilot_collector_errors_total", "Evidence sources that failed", ["source"])
STAGE_SECONDS = Histogram(
    "copilot_stage_seconds", "Time per pipeline stage", ["stage"], buckets=(0.5, 1, 2, 5, 10, 20, 30, 60, 120)
)
TIME_TO_HYPOTHESIS = Histogram(
    "copilot_time_to_hypothesis_seconds",
    "Webhook received -> message posted",
    buckets=(5, 10, 20, 30, 45, 60, 90, 120),
)
COLLECT_TIMEOUT_SECONDS = 15


class Deduplicator:
    """Alertmanager repeats firing alerts; analyse each one once per TTL."""

    def __init__(self, ttl_seconds: int):
        self.ttl = ttl_seconds
        self._seen: dict[str, float] = {}

    def first_time(self, key: str) -> bool:
        now = time.monotonic()
        self._seen = {k: t for k, t in self._seen.items() if now - t < self.ttl}
        if key in self._seen:
            return False
        self._seen[key] = now
        return True


class IncidentPipeline:
    def __init__(
        self,
        settings: Settings,
        analyzer: Analyzer,
        notifier: Notifier,
        prometheus: PrometheusCollector | None = None,
        loki: LokiCollector | None = None,
        github: GitHubCollector | None = None,
    ):
        self.settings = settings
        self.analyzer = analyzer
        self.notifier = notifier
        self.prometheus = prometheus
        self.loki = loki
        self.github = github
        self.dedupe = Deduplicator(settings.dedupe_ttl_seconds)

    def should_handle(self, alert: Alert) -> bool:
        if alert.status != "firing" and not self.settings.analyze_resolved:
            return False
        if not self.dedupe.first_time(alert.key):
            DUPLICATES.inc()
            return False
        return True

    async def gather(self, alert: Alert) -> IncidentContext:
        end = datetime.now(UTC)
        start = min(alert.starts_at, end) - timedelta(minutes=self.settings.lookback_minutes)
        context = IncidentContext(alert=alert, window_start=start, window_end=end)

        jobs: dict[str, asyncio.Future] = {}
        if self.prometheus:
            jobs["prometheus"] = self.prometheus.collect(alert, start, end)
        if self.loki:
            jobs["loki"] = self.loki.collect(alert, start, end)
        if self.github:
            jobs["github"] = self.github.collect(start, end)

        with STAGE_SECONDS.labels("collect").time():
            results = await asyncio.gather(
                *(asyncio.wait_for(job, COLLECT_TIMEOUT_SECONDS) for job in jobs.values()),
                return_exceptions=True,
            )
        for source, value in zip(jobs, results, strict=True):
            if isinstance(value, BaseException):
                COLLECTOR_ERRORS.labels(source).inc()
                reason = (
                    "timed out" if isinstance(value, TimeoutError) else f"{type(value).__name__}: {value}"
                )
                context.collection_errors.append(f"{source}: {reason}")
                log.warning("collector %s failed: %s", source, reason)
            elif source == "prometheus":
                context.metrics = value
            elif source == "loki":
                context.logs = value
            elif source == "github":
                context.deploys = value
        return context

    async def handle(self, alert: Alert, received_at: float | None = None) -> AnalysisResult:
        received_at = received_at or time.perf_counter()
        context = await self.gather(alert)

        with STAGE_SECONDS.labels("analyze").time():
            try:
                result = await self.analyzer.analyze(context)
            except AnalysisError as exc:
                log.error("analysis failed for %s: %s", alert.name, exc)
                result = AnalysisResult(analysis=None, analyzer=self.analyzer.name, error=str(exc))
            except Exception as exc:
                # Last resort: an unexpected bug must not leave the on-call engineer with silence.
                log.exception("unexpected analyzer failure for %s", alert.name)
                result = AnalysisResult(
                    analysis=None, analyzer=self.analyzer.name, error=f"internal error: {type(exc).__name__}"
                )

        postmortem = render_postmortem(context, result)
        try:
            path = save_postmortem(self.settings.postmortem_dir, context, postmortem)
        except OSError as exc:  # a read-only disk must not stop the Slack post
            log.warning("could not save postmortem: %s", exc)
            path = None

        with STAGE_SECONDS.labels("notify").time():
            await self.notifier.post(context, result, postmortem)

        elapsed = time.perf_counter() - received_at
        TIME_TO_HYPOTHESIS.observe(elapsed)
        INCIDENTS.labels("analysed" if result.analysis else "no_analysis").inc()
        log.info("incident %s handled in %.1fs (postmortem: %s)", alert.name, elapsed, path)
        return result
