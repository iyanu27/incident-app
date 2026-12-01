from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from incident_copilot.config import Settings
from incident_copilot.models import (
    Alert,
    Analysis,
    AnalysisResult,
    Confidence,
    Deploy,
    Evidence,
    EvidenceSource,
    IncidentContext,
    LogPattern,
    MetricSeries,
    TimelineEntry,
)

NOW = datetime.now(UTC).replace(microsecond=0)


def alertmanager_payload(status: str = "firing", fingerprint: str = "abc123") -> dict:
    return {
        "version": "4",
        "status": status,
        "receiver": "incident-copilot",
        "alerts": [
            {
                "status": status,
                "labels": {"alertname": "HighErrorRate", "service": "payments-api", "severity": "critical"},
                "annotations": {"summary": "payments-api 5xx ratio above 5%"},
                "startsAt": (NOW - timedelta(minutes=2)).isoformat(),
                "endsAt": "0001-01-01T00:00:00Z",
                "generatorURL": "http://prometheus:9090/graph?g0.expr=job%3Aerror_ratio%3Arate1m+%3E+0.05&g0.tab=1",
                "fingerprint": fingerprint,
            }
        ],
        "commonLabels": {"alertname": "HighErrorRate"},
        "externalURL": "http://alertmanager:9093",
    }


@pytest.fixture
def alert() -> Alert:
    return Alert.model_validate(alertmanager_payload()["alerts"][0])


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(analyzer="offline", postmortem_dir=tmp_path / "postmortems", dedupe_ttl_seconds=60)


@pytest.fixture
def context(alert: Alert) -> IncidentContext:
    return IncidentContext(
        alert=alert,
        window_start=NOW - timedelta(minutes=30),
        window_end=NOW,
        metrics=[
            MetricSeries(
                title="Error ratio (5xx / all)",
                query="q",
                first=0.0,
                last=0.31,
                minimum=0.0,
                maximum=0.34,
                samples=[(NOW.isoformat(), 0.31)],
            )
        ],
        logs=[
            LogPattern(
                pattern="db pool exhausted: waited <n>ms",
                count=412,
                first_seen=NOW.isoformat(),
                last_seen=NOW.isoformat(),
                example="db pool exhausted: waited 5000ms",
            )
        ],
        deploys=[
            Deploy(
                source="github-webhook",
                repo="acme/payments-api",
                title="deploy: reduce DB pool to 2",
                sha="9f1c2ab",
                status="success",
                at=NOW - timedelta(minutes=5),
            )
        ],
    )


@pytest.fixture
def analysis() -> Analysis:
    return Analysis(
        title="Payments failing: DB connection pool exhausted",
        summary="About a third of payment requests return 500.",
        root_cause_hypothesis="Deploy 9f1c2ab reduced the DB pool to 2 connections.",
        confidence=Confidence.high,
        evidence=[Evidence(source=EvidenceSource.logs, detail="412x db pool exhausted")],
        suspect_change="acme/payments-api@9f1c2ab",
        alternative_hypotheses=["Database slowness"],
        immediate_actions=["Roll back payments-api to the previous release"],
        next_checks=["kubectl rollout history deploy/payments-api"],
        timeline=[TimelineEntry(time=NOW.isoformat(), event="alert fired")],
        missing_data=[],
    )


class RecordingNotifier:
    name = "recording"

    def __init__(self):
        self.posts: list[tuple[IncidentContext, AnalysisResult, str]] = []

    async def post(self, context, result, postmortem) -> str:
        self.posts.append((context, result, postmortem))
        return "ref-1"


@pytest.fixture
def notifier() -> RecordingNotifier:
    return RecordingNotifier()
