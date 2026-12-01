"""Data shapes: what comes in (alerts, deploy events), what we gather, and what Claude returns."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from enum import StrEnum
from urllib.parse import parse_qs, urlparse

from pydantic import BaseModel, ConfigDict, Field

# --------------------------------------------------------------------------------------------
# Input: Alertmanager webhook (https://prometheus.io/docs/alerting/latest/configuration/#webhook_config)
# --------------------------------------------------------------------------------------------


class Alert(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    status: str = "firing"
    labels: dict[str, str] = Field(default_factory=dict)
    annotations: dict[str, str] = Field(default_factory=dict)
    starts_at: datetime = Field(default_factory=lambda: datetime.now(UTC), alias="startsAt")
    ends_at: datetime | None = Field(default=None, alias="endsAt")
    generator_url: str = Field(default="", alias="generatorURL")
    fingerprint: str = ""

    @property
    def name(self) -> str:
        return self.labels.get("alertname", "UnnamedAlert")

    @property
    def service(self) -> str:
        for key in ("service", "app", "job", "container"):
            if self.labels.get(key):
                return self.labels[key]
        return "unknown"

    @property
    def severity(self) -> str:
        return self.labels.get("severity", "unknown")

    @property
    def key(self) -> str:
        """Identity of one firing, for de-duplication.

        Alertmanager re-sends a firing alert on every group_interval with the same fingerprint
        and startsAt. If the alert resolves and fires again, startsAt changes: that is a new
        incident and must be analysed again, so both are part of the key.
        """
        identity = (
            self.fingerprint
            or hashlib.sha256(
                ",".join(f"{k}={v}" for k, v in sorted(self.labels.items())).encode()
            ).hexdigest()[:16]
        )
        return f"{identity}@{self.starts_at.isoformat()}"

    @property
    def expression(self) -> str | None:
        """The PromQL that fired, recovered from Prometheus' generatorURL (?g0.expr=...)."""
        if not self.generator_url:
            return None
        values = parse_qs(urlparse(self.generator_url).query).get("g0.expr")
        return values[0] if values else None


class AlertmanagerPayload(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    status: str = "firing"
    receiver: str = ""
    alerts: list[Alert] = Field(default_factory=list)
    common_labels: dict[str, str] = Field(default_factory=dict, alias="commonLabels")
    external_url: str = Field(default="", alias="externalURL")


# --------------------------------------------------------------------------------------------
# Gathered evidence
# --------------------------------------------------------------------------------------------


class MetricSeries(BaseModel):
    """One PromQL series, summarised so the prompt stays small (no raw sample dumps)."""

    title: str
    query: str
    labels: dict[str, str] = Field(default_factory=dict)
    first: float | None = None
    last: float | None = None
    minimum: float | None = None
    maximum: float | None = None
    # A handful of evenly spaced points, oldest first, so the shape of the curve survives.
    samples: list[tuple[str, float]] = Field(default_factory=list)


class LogPattern(BaseModel):
    """Log lines grouped by shape (numbers, ids and hex stripped) with a count and an example."""

    pattern: str
    count: int
    first_seen: str
    last_seen: str
    example: str
    labels: dict[str, str] = Field(default_factory=dict)


class Deploy(BaseModel):
    source: str  # "github-webhook" | "github-api"
    repo: str
    title: str
    sha: str = ""
    ref: str = ""
    actor: str = ""
    status: str = ""
    url: str = ""
    at: datetime


class IncidentContext(BaseModel):
    alert: Alert
    window_start: datetime
    window_end: datetime
    metrics: list[MetricSeries] = Field(default_factory=list)
    logs: list[LogPattern] = Field(default_factory=list)
    deploys: list[Deploy] = Field(default_factory=list)
    # A source that failed is reported, not fatal: a partial picture beats no picture.
    collection_errors: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------------------------------
# Output: the structured analysis Claude must return (validated by the SDK against this model)
# --------------------------------------------------------------------------------------------


class Confidence(StrEnum):
    low = "low"
    medium = "medium"
    high = "high"


class EvidenceSource(StrEnum):
    alert = "alert"
    metrics = "metrics"
    logs = "logs"
    deploys = "deploys"


class Evidence(BaseModel):
    source: EvidenceSource
    detail: str = Field(description="A specific observation quoted or computed from the data.")


class TimelineEntry(BaseModel):
    time: str = Field(description="ISO-8601 UTC timestamp taken from the data.")
    event: str


class Analysis(BaseModel):
    title: str = Field(description="Short incident title, under 80 characters.")
    summary: str = Field(description="Two or three sentences: what is broken and for whom.")
    root_cause_hypothesis: str = Field(
        description="The most likely cause, stated as a hypothesis the on-call engineer can test."
    )
    confidence: Confidence
    evidence: list[Evidence] = Field(description="Observations that support the hypothesis, strongest first.")
    suspect_change: str | None = Field(
        default=None,
        description="The deploy or commit most likely responsible, or null if none fits.",
    )
    alternative_hypotheses: list[str] = Field(
        description="Other plausible causes that the evidence does not rule out."
    )
    immediate_actions: list[str] = Field(
        description="Safe mitigation steps, most effective first (e.g. roll back, scale, fail over)."
    )
    next_checks: list[str] = Field(
        description="Concrete queries or commands that would confirm or reject the hypothesis."
    )
    timeline: list[TimelineEntry] = Field(description="Key events in time order.")
    missing_data: list[str] = Field(
        description="Evidence that was unavailable or that would raise confidence."
    )


class AnalysisResult(BaseModel):
    """An analysis plus how it was produced, for the Slack footer and metrics."""

    analysis: Analysis | None
    analyzer: str
    model: str | None = None
    duration_seconds: float = 0.0
    input_tokens: int | None = None
    output_tokens: int | None = None
    request_id: str | None = None
    error: str | None = None
