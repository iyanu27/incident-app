"""Pull recent error logs from Loki (HTTP API /loki/api/v1/query_range) and group them.

Thousands of near-identical lines would waste tokens and bury the signal, so lines are
normalised (ids, numbers, hex, quoted values replaced) and counted per pattern.
"""

from __future__ import annotations

import json
import re
from collections import OrderedDict
from datetime import UTC, datetime

import httpx

from ..models import Alert, LogPattern

ERROR_FILTER = r'|~ "(?i)(error|exception|fail|fatal|panic|timeout|refused|denied|unavailable)"'
MAX_PATTERNS = 25
MAX_LINE_CHARS = 600

_NORMALISERS = [
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "<uuid>"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ][\d:.]+(?:Z|[+-]\d{2}:?\d{2})?\b"), "<ts>"),
    (re.compile(r"\b0x[0-9a-f]+\b|\b[0-9a-f]{12,}\b", re.I), "<hex>"),
    (re.compile(r"\b\d+(?:\.\d+)?(ms|s|m)?\b"), r"<n>\1"),
]


def normalise(line: str) -> str:
    # Structured (JSON) logs: group on level + message, ignore per-request fields.
    if line.startswith("{"):
        try:
            record = json.loads(line)
        except ValueError:
            record = None
        if isinstance(record, dict):
            message = record.get("msg") or record.get("message") or record.get("error")
            if isinstance(message, str):
                level = record.get("level") or record.get("severity") or ""
                line = f"{level}: {message}" if level else message
    for pattern, replacement in _NORMALISERS:
        line = pattern.sub(replacement, line)
    return line[:200]


def selector_for(alert: Alert) -> str:
    for key in ("service", "app", "job", "container", "namespace"):
        if alert.labels.get(key):
            value = alert.labels[key].replace("\\", "\\\\").replace('"', '\\"')
            return f'{{{key}="{value}"}}'
    return '{job=~".+"}'


class LokiCollector:
    name = "loki"

    def __init__(self, base_url: str, client: httpx.AsyncClient, max_lines: int = 300):
        self.base_url = base_url
        self.client = client
        self.max_lines = max_lines

    async def _query(self, logql: str, start: datetime, end: datetime) -> list[tuple[int, str, dict]]:
        response = await self.client.get(
            f"{self.base_url}/loki/api/v1/query_range",
            params={
                "query": logql,
                "start": int(start.timestamp() * 1e9),
                "end": int(end.timestamp() * 1e9),
                "limit": self.max_lines,
                "direction": "backward",
            },
        )
        response.raise_for_status()
        lines: list[tuple[int, str, dict]] = []
        for stream in response.json().get("data", {}).get("result", []):
            labels = stream.get("stream", {})
            for ts, line in stream.get("values", []):
                lines.append((int(ts), line, labels))
        lines.sort(key=lambda item: item[0])
        return lines

    async def collect(self, alert: Alert, start: datetime, end: datetime) -> list[LogPattern]:
        selector = selector_for(alert)
        lines = await self._query(f"{selector} {ERROR_FILTER}", start, end)
        if not lines:
            # No error-looking lines: send the most recent lines of any kind instead.
            lines = (await self._query(selector, start, end))[-50:]

        groups: OrderedDict[str, LogPattern] = OrderedDict()
        for ts, line, labels in lines:
            when = datetime.fromtimestamp(ts / 1e9, UTC).isoformat(timespec="seconds")
            key = normalise(line)
            if key in groups:
                group = groups[key]
                group.count += 1
                group.last_seen = when
            else:
                groups[key] = LogPattern(
                    pattern=key,
                    count=1,
                    first_seen=when,
                    last_seen=when,
                    example=line[:MAX_LINE_CHARS],
                    labels={k: v for k, v in labels.items() if k in {"service", "level", "pod"}},
                )
        return sorted(groups.values(), key=lambda g: g.count, reverse=True)[:MAX_PATTERNS]
