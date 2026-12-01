from types import SimpleNamespace

import anthropic
import httpx
import pydantic
import pytest

from incident_copilot.analyzer import (
    SYSTEM_PROMPT,
    AnalysisError,
    ClaudeAnalyzer,
    OfflineAnalyzer,
    render_context,
)
from incident_copilot.models import Analysis


class FakeMessages:
    def __init__(self, response=None, error: Exception | None = None):
        self.response = response
        self.error = error
        self.calls: list[dict] = []

    async def parse(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return self.response


def fake_client(messages: FakeMessages):
    return SimpleNamespace(beta=SimpleNamespace(messages=messages))


def response(parsed, stop_reason="end_turn"):
    return SimpleNamespace(
        parsed_output=parsed,
        stop_reason=stop_reason,
        stop_details=None,
        model="claude-opus-5-5",
        usage=SimpleNamespace(input_tokens=3100, output_tokens=900),
        _request_id="req_123",
    )


async def test_claude_request_shape(context, analysis):
    messages = FakeMessages(response(analysis))
    result = await ClaudeAnalyzer(client=fake_client(messages), effort="low").analyze(context)

    call = messages.calls[0]
    assert call["model"] == "claude-opus-5-5"
    assert call["output_format"] is Analysis
    assert call["output_config"] == {"effort": "low"}
    assert call["fallbacks"] == "default"
    assert "server-side-fallback-2026-07-01" in call["betas"]
    assert "thinking" not in call  # always on for this model; effort controls depth
    assert call["system"] == SYSTEM_PROMPT
    assert result.analysis == analysis
    assert (result.input_tokens, result.output_tokens, result.request_id) == (3100, 900, "req_123")


async def test_refusal_returns_error_not_exception(context):
    messages = FakeMessages(response(None, stop_reason="refusal"))
    result = await ClaudeAnalyzer(client=fake_client(messages)).analyze(context)
    assert result.analysis is None and "declined" in result.error


async def test_truncated_output_is_reported(context):
    messages = FakeMessages(response(None, stop_reason="max_tokens"))
    result = await ClaudeAnalyzer(client=fake_client(messages)).analyze(context)
    assert "max_tokens" in result.error


def _status_error(cls, status):
    request = httpx.Request("POST", "https://api.anthropic.com/v1/messages")
    return cls("boom", response=httpx.Response(status, request=request), body=None)


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (_status_error(anthropic.AuthenticationError, 401), "ANTHROPIC_API_KEY"),
        (_status_error(anthropic.RateLimitError, 429), "rate limit"),
        (_status_error(anthropic.InternalServerError, 500), "error 500"),
        (anthropic.APIConnectionError(request=httpx.Request("POST", "https://x")), "Could not reach"),
    ],
)
async def test_api_errors_become_analysis_errors(context, error, expected):
    analyzer = ClaudeAnalyzer(client=fake_client(FakeMessages(error=error)))
    with pytest.raises(AnalysisError, match=expected):
        await analyzer.analyze(context)


async def test_schema_mismatch_becomes_analysis_error(context):
    try:
        Analysis.model_validate_json("{")
    except pydantic.ValidationError as exc:
        error = exc
    analyzer = ClaudeAnalyzer(client=fake_client(FakeMessages(error=error)))
    with pytest.raises(AnalysisError, match="schema"):
        await analyzer.analyze(context)


def test_render_context_is_tagged_and_redacted(context):
    context.logs[0].example = "auth failed for bob@example.com password=letmein"
    text = render_context(context)
    for tag in ("<alert>", "<metrics>", "<logs>", "<changes>"):
        assert tag in text
    assert "bob@example.com" not in text and "letmein" not in text
    assert "9f1c2ab" in text


def test_render_context_marks_missing_sources(context):
    context.metrics, context.logs, context.deploys = [], [], []
    context.collection_errors = ["loki: timed out"]
    text = render_context(context)
    assert "<logs>none collected</logs>" in text and "loki: timed out" in text


async def test_offline_analyzer_blames_change_before_alert(context):
    result = await OfflineAnalyzer().analyze(context)
    assert result.analysis.suspect_change.startswith("acme/payments-api@9f1c2ab")
    assert result.analysis.confidence.value == "medium"


async def test_missing_credentials_becomes_analysis_error(context):
    error = TypeError('"Could not resolve authentication method. Expected one of api_key, ..."')
    analyzer = ClaudeAnalyzer(client=fake_client(FakeMessages(error=error)))
    with pytest.raises(AnalysisError, match="ANTHROPIC_API_KEY"):
        await analyzer.analyze(context)

