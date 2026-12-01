import asyncio
import hashlib
import hmac
import io
import json
from types import SimpleNamespace

import httpx

from incident_copilot.analyzer import AnalysisError, OfflineAnalyzer
from incident_copilot.app import create_app
from incident_copilot.collectors import DeployLog
from incident_copilot.models import AnalysisResult
from incident_copilot.notify import ConsoleNotifier, SlackNotifier, build_blocks
from incident_copilot.pipeline import Deduplicator, IncidentPipeline
from incident_copilot.postmortem import render_postmortem

from .conftest import alertmanager_payload


class FailingCollector:
    async def collect(self, *args):
        raise httpx.ConnectError("connection refused")


class StaticCollector:
    def __init__(self, value):
        self.value = value

    async def collect(self, *args):
        return self.value


class BrokenAnalyzer:
    name = "claude"

    async def analyze(self, context):
        raise AnalysisError("Claude API rate limit reached after retries")


async def test_pipeline_survives_failing_source(settings, alert, notifier, context):
    pipeline = IncidentPipeline(
        settings,
        OfflineAnalyzer(),
        notifier,
        prometheus=FailingCollector(),
        loki=StaticCollector(context.logs),
    )
    result = await pipeline.handle(alert)

    posted_context, posted_result, postmortem = notifier.posts[0]
    assert posted_result is result and result.analysis is not None
    assert posted_context.logs == context.logs
    assert posted_context.collection_errors == ["prometheus: ConnectError: connection refused"]
    assert "# Postmortem (draft)" in postmortem
    assert len(list(settings.postmortem_dir.glob("*.md"))) == 1


async def test_pipeline_posts_even_when_analysis_fails(settings, alert, notifier):
    result = await IncidentPipeline(settings, BrokenAnalyzer(), notifier).handle(alert)
    assert result.analysis is None and "rate limit" in result.error
    assert len(notifier.posts) == 1


def test_dedupe_and_resolved_filtering(settings, alert, notifier):
    pipeline = IncidentPipeline(settings, OfflineAnalyzer(), notifier)
    assert pipeline.should_handle(alert)
    assert not pipeline.should_handle(alert)  # repeat notification
    resolved = alert.model_copy(update={"status": "resolved", "fingerprint": "other"})
    assert not pipeline.should_handle(resolved)


def test_dedupe_expires():
    d = Deduplicator(ttl_seconds=0)
    assert d.first_time("a") and d.first_time("a")


def test_postmortem_without_analysis_has_todos(context):
    doc = render_postmortem(context, AnalysisResult(analysis=None, analyzer="claude", error="x"))
    assert "_TODO: fill in_" in doc and "deploy: reduce DB pool to 2" in doc


async def test_console_output(context, analysis):
    out = io.StringIO()
    result = AnalysisResult(
        analysis=analysis, analyzer="claude", model="claude-opus-5-5", duration_seconds=8.2
    )
    await ConsoleNotifier(out).post(context, result, "")
    text = out.getvalue()
    assert "HIGH confidence" in text and "Roll back payments-api" in text and "took=8.2s" in text


async def test_slack_posts_message_and_threads_postmortem(context, analysis):
    calls = {}

    async def chat_post(**kw):
        calls["chat"] = kw
        return {"ts": "1700000000.0001", "channel": "C123"}

    async def upload(**kw):
        calls["upload"] = kw

    client = SimpleNamespace(chat_postMessage=chat_post, files_upload_v2=upload)
    result = AnalysisResult(analysis=analysis, analyzer="claude")
    ts = await SlackNotifier("xoxb-x", "#incidents", client=client).post(context, result, "# PM")

    assert ts == "1700000000.0001"
    assert calls["chat"]["channel"] == "#incidents"
    assert calls["upload"]["thread_ts"] == ts and calls["upload"]["content"] == "# PM"
    blocks = calls["chat"]["blocks"]
    assert blocks[0]["type"] == "header"
    assert any("Root cause hypothesis" in b.get("text", {}).get("text", "") for b in blocks)
    assert all(len(b.get("text", {}).get("text", "")) <= 3000 for b in blocks)


def test_slack_blocks_without_analysis(context):
    blocks = build_blocks(context, AnalysisResult(analysis=None, analyzer="claude", error="no key"))
    assert "No AI analysis" in blocks[2]["text"]["text"]


async def _client(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


async def test_alertmanager_webhook_accepts_then_dedupes(settings, notifier):
    pipeline = IncidentPipeline(settings, OfflineAnalyzer(), notifier)
    app = create_app(settings, pipeline=pipeline)
    async with app.router.lifespan_context(app), await _client(app) as client:
        first = await client.post("/webhooks/alertmanager", json=alertmanager_payload())
        second = await client.post("/webhooks/alertmanager", json=alertmanager_payload())
        for _ in range(50):
            if notifier.posts:
                break
            await asyncio.sleep(0.02)
        metrics = await client.get("/metrics")

    assert first.status_code == 202 and first.json() == {"accepted": ["HighErrorRate"], "skipped": 0}
    assert second.json() == {"accepted": [], "skipped": 1}
    assert len(notifier.posts) == 1
    assert "copilot_time_to_hypothesis_seconds" in metrics.text


async def test_github_webhook_requires_valid_signature(settings, notifier):
    settings = settings.__class__(**{**settings.__dict__, "github_webhook_secret": "s3cret"})
    log = DeployLog()
    app = create_app(
        settings, pipeline=IncidentPipeline(settings, OfflineAnalyzer(), notifier), deploy_log=log
    )
    body = json.dumps(
        {
            "action": "completed",
            "repository": {"full_name": "acme/api"},
            "workflow_run": {
                "name": "deploy",
                "display_title": "v2",
                "head_sha": "abc",
                "conclusion": "success",
                "updated_at": "2026-12-01T10:00:00Z",
            },
        }
    ).encode()
    good = "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    async with app.router.lifespan_context(app), await _client(app) as client:
        bad = await client.post(
            "/webhooks/github",
            content=body,
            headers={"X-GitHub-Event": "workflow_run", "X-Hub-Signature-256": "sha256=00"},
        )
        ok = await client.post(
            "/webhooks/github",
            content=body,
            headers={"X-GitHub-Event": "workflow_run", "X-Hub-Signature-256": good},
        )
        health = await client.get("/healthz")

    assert bad.status_code == 401
    assert ok.status_code == 202 and ok.json() == {"recorded": True}
    assert health.json() == {"status": "ok"}
    assert len(log._events) == 1


async def test_unwritable_postmortem_dir_does_not_block_notification(settings, alert, notifier, tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    settings = settings.__class__(**{**settings.__dict__, "postmortem_dir": blocker / "sub"})
    await IncidentPipeline(settings, OfflineAnalyzer(), notifier).handle(alert)
    assert len(notifier.posts) == 1


class BuggyAnalyzer:
    name = "claude"

    async def analyze(self, context):
        raise KeyError("oops")


async def test_unexpected_analyzer_bug_still_notifies(settings, alert, notifier):
    result = await IncidentPipeline(settings, BuggyAnalyzer(), notifier).handle(alert)
    assert result.error == "internal error: KeyError" and len(notifier.posts) == 1
