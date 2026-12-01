"""Pull the metrics around an alert from Prometheus (HTTP API /api/v1/query_range)."""

from __future__ import annotations

import asyncio
import math
from datetime import UTC, datetime

import httpx

from ..models import Alert, MetricSeries

# Standard RED + saturation queries, filled in with the alert's service label. They assume the
# common conventions (http_requests_total, *_duration_seconds_bucket, cAdvisor container_*);
# a query that returns nothing is simply skipped.
SERVICE_QUERIES: dict[str, str] = {
    "Request rate (req/s)": 'sum(rate(http_requests_total{{service="{service}"}}[1m]))',
    "Error ratio (5xx / all)": (
        'sum(rate(http_requests_total{{service="{service}",status=~"5.."}}[1m]))'
        ' / clamp_min(sum(rate(http_requests_total{{service="{service}"}}[1m])), 1e-9)'
    ),
    "p95 latency (s)": (
        "histogram_quantile(0.95, sum by (le) "
        '(rate(http_request_duration_seconds_bucket{{service="{service}"}}[1m])))'
    ),
    "Errors by type (err/s)": ('sum by (reason) (rate(app_errors_total{{service="{service}"}}[1m]))'),
    "In-flight / pool saturation": 'max by (pool) (app_pool_in_use_ratio{{service="{service}"}})',
    "CPU (cores)": 'sum(rate(container_cpu_usage_seconds_total{{container="{service}"}}[1m]))',
    "Restarts": 'sum(kube_pod_container_status_restarts_total{{container="{service}"}})',
}

MAX_SERIES_PER_QUERY = 5
SAMPLES_KEPT = 8


def _num(value: str) -> float | None:
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    return None if math.isnan(f) or math.isinf(f) else round(f, 6)


def _summarise(title: str, query: str, result: dict) -> MetricSeries | None:
    points = [
        (datetime.fromtimestamp(float(ts), UTC).isoformat(timespec="seconds"), v)
        for ts, raw in result.get("values", [])
        if (v := _num(raw)) is not None
    ]
    if not points:
        return None
    values = [v for _, v in points]
    step = max(1, len(points) // SAMPLES_KEPT)
    samples = points[::step][-SAMPLES_KEPT:]
    if samples[-1] != points[-1]:
        samples.append(points[-1])
    return MetricSeries(
        title=title,
        query=query,
        labels={k: v for k, v in result.get("metric", {}).items() if k != "__name__"},
        first=values[0],
        last=values[-1],
        minimum=min(values),
        maximum=max(values),
        samples=samples,
    )


class PrometheusCollector:
    name = "prometheus"

    def __init__(self, base_url: str, client: httpx.AsyncClient):
        self.base_url = base_url
        self.client = client

    def queries_for(self, alert: Alert) -> dict[str, str]:
        queries: dict[str, str] = {}
        if alert.expression:
            queries["Alert expression"] = alert.expression
        if alert.service != "unknown":
            for title, template in SERVICE_QUERIES.items():
                queries[title] = template.format(service=alert.service)
        return queries

    async def _query(
        self, title: str, query: str, start: datetime, end: datetime, step: int
    ) -> list[MetricSeries]:
        response = await self.client.get(
            f"{self.base_url}/api/v1/query_range",
            params={"query": query, "start": start.timestamp(), "end": end.timestamp(), "step": step},
        )
        response.raise_for_status()
        body = response.json()
        if body.get("status") != "success":
            return []
        results = body["data"]["result"][:MAX_SERIES_PER_QUERY]
        return [s for r in results if (s := _summarise(title, query, r))]

    async def collect(self, alert: Alert, start: datetime, end: datetime) -> list[MetricSeries]:
        step = max(15, int((end - start).total_seconds() // 120))  # ~120 points per series
        batches = await asyncio.gather(
            *(self._query(t, q, start, end, step) for t, q in self.queries_for(alert).items())
        )
        return [series for batch in batches for series in batch]
