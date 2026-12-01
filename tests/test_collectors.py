import hashlib
import hmac
from datetime import UTC, datetime, timedelta

import httpx
import respx

from incident_copilot.collectors import (
    DeployLog,
    GitHubCollector,
    LokiCollector,
    PrometheusCollector,
    deploy_from_webhook,
    verify_signature,
)
from incident_copilot.collectors.loki import normalise, selector_for
from incident_copilot.models import Alert

END = datetime.now(UTC)
START = END - timedelta(minutes=30)


@respx.mock
async def test_prometheus_summarises_series(alert: Alert):
    ts = START.timestamp()
    values = [[ts + i * 15, str(v)] for i, v in enumerate([0.0, 0.01, 0.2, 0.31, "NaN"])]
    route = respx.get("http://prom/api/v1/query_range").mock(
        return_value=httpx.Response(
            200,
            json={
                "status": "success",
                "data": {
                    "resultType": "matrix",
                    "result": [{"metric": {"__name__": "x", "pod": "p1"}, "values": values}],
                },
            },
        )
    )
    async with httpx.AsyncClient() as client:
        series = await PrometheusCollector("http://prom", client).collect(alert, START, END)

    # alert expression + every templated service query
    assert route.call_count == 1 + 7
    first = series[0]
    assert first.title == "Alert expression"
    assert first.first == 0.0 and first.last == 0.31 and first.maximum == 0.31
    assert first.labels == {"pod": "p1"}  # __name__ dropped, NaN ignored


@respx.mock
async def test_prometheus_skips_empty_results(alert: Alert):
    respx.get("http://prom/api/v1/query_range").mock(
        return_value=httpx.Response(200, json={"status": "success", "data": {"result": []}})
    )
    async with httpx.AsyncClient() as client:
        assert await PrometheusCollector("http://prom", client).collect(alert, START, END) == []


def test_loki_normalise_groups_similar_lines():
    a = normalise("timeout after 5000ms calling db id=3f2a9c1e-1111-2222-3333-444455556666")
    b = normalise("timeout after 120ms calling db id=aaaaaaaa-1111-2222-3333-444455556666")
    assert a == b


def test_loki_selector_escapes_quotes():
    assert selector_for(Alert(labels={"service": 'pay"ments'})) == '{service="pay\\"ments"}'


@respx.mock
async def test_loki_groups_and_counts(alert: Alert):
    ns = int(START.timestamp() * 1e9)
    stream = {
        "stream": {"service": "payments-api", "level": "error", "secret": "x"},
        "values": [[str(ns + i), f"db pool exhausted: waited {5000 + i}ms"] for i in range(5)]
        + [[str(ns + 10), "card declined by issuer"]],
    }
    route = respx.get("http://loki/loki/api/v1/query_range").mock(
        return_value=httpx.Response(200, json={"data": {"result": [stream]}})
    )
    async with httpx.AsyncClient() as client:
        patterns = await LokiCollector("http://loki", client).collect(alert, START, END)

    assert 'service="payments-api"' in route.calls[0].request.url.params["query"]
    assert patterns[0].count == 5 and patterns[0].pattern == "db pool exhausted: waited <n>ms"
    assert patterns[0].labels == {"service": "payments-api", "level": "error"}
    assert patterns[1].count == 1


@respx.mock
async def test_loki_falls_back_to_any_lines_when_no_errors(alert: Alert):
    ns = str(int(START.timestamp() * 1e9))
    route = respx.get("http://loki/loki/api/v1/query_range").mock(
        side_effect=[
            httpx.Response(200, json={"data": {"result": []}}),
            httpx.Response(
                200, json={"data": {"result": [{"stream": {}, "values": [[ns, "GET /pay 200"]]}]}}
            ),
        ]
    )
    async with httpx.AsyncClient() as client:
        patterns = await LokiCollector("http://loki", client).collect(alert, START, END)
    assert route.call_count == 2 and patterns[0].example == "GET /pay 200"


def test_github_signature():
    body = b'{"zen":"hi"}'
    sig = "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    assert verify_signature("s3cret", body, sig)
    assert not verify_signature("s3cret", body, "sha256=deadbeef")
    assert not verify_signature("s3cret", body, None)
    assert not verify_signature("", body, sig)


def test_workflow_run_webhook_becomes_deploy():
    deploy = deploy_from_webhook(
        "workflow_run",
        {
            "action": "completed",
            "repository": {"full_name": "acme/payments-api"},
            "workflow_run": {
                "name": "deploy",
                "display_title": "reduce DB pool",
                "head_sha": "9f1c2ab0000000",
                "head_branch": "main",
                "actor": {"login": "dev"},
                "conclusion": "success",
                "html_url": "https://github.com/x",
                "updated_at": "2026-12-01T10:00:00Z",
            },
        },
    )
    assert deploy.title == "deploy: reduce DB pool" and deploy.sha == "9f1c2ab00000"
    assert deploy.at == datetime(2026, 12, 1, 10, tzinfo=UTC)
    assert deploy_from_webhook("workflow_run", {"action": "requested"}) is None
    assert deploy_from_webhook("push", {}) is None


@respx.mock
async def test_github_api_merges_with_webhook_log():
    log = DeployLog()
    log.add(
        deploy_from_webhook(
            "deployment_status",
            {
                "repository": {"full_name": "acme/api"},
                "deployment": {
                    "environment": "prod",
                    "description": "v1.4.2",
                    "sha": "aaa111",
                    "ref": "main",
                },
                "deployment_status": {
                    "state": "success",
                    "created_at": (END - timedelta(minutes=3)).isoformat(),
                },
            },
        )
    )
    respx.get("https://api.github.com/repos/acme/api/deployments").mock(
        return_value=httpx.Response(
            200,
            json=[
                {
                    "environment": "prod",
                    "description": "old",
                    "sha": "old",
                    "created_at": "2020-01-01T00:00:00Z",
                }
            ],
        )
    )
    commits = respx.get("https://api.github.com/repos/acme/api/commits").mock(
        return_value=httpx.Response(
            200,
            json=[
                {
                    "sha": "bbb222",
                    "html_url": "u",
                    "author": {"login": "dev"},
                    "commit": {"message": "Reduce pool size\n\nbody", "committer": {"date": END.isoformat()}},
                }
            ],
        )
    )
    async with httpx.AsyncClient() as client:
        changes = await GitHubCollector(client, log, token="ghp_x", repos=["acme/api"]).collect(START, END)

    assert [c.title for c in changes] == ["commit: Reduce pool size", "deploy to prod: v1.4.2"]
    assert commits.calls[0].request.headers["Authorization"] == "Bearer ghp_x"


def test_loki_normalise_json_uses_level_and_message():
    a = normalise('{"level": "error", "msg": "pool exhausted after 5000ms", "payment_id": "x1"}')
    b = normalise('{"level": "error", "msg": "pool exhausted after 20ms", "payment_id": "y2"}')
    assert a == b == "error: pool exhausted after <n>ms"
