from incident_copilot.models import Alert, AlertmanagerPayload
from incident_copilot.redact import redact

from .conftest import alertmanager_payload


def test_payload_parses_alertmanager_shape():
    payload = AlertmanagerPayload.model_validate(alertmanager_payload())
    alert = payload.alerts[0]
    assert alert.name == "HighErrorRate"
    assert alert.service == "payments-api"
    assert alert.severity == "critical"
    assert alert.key.startswith("abc123@")


def test_expression_recovered_from_generator_url(alert: Alert):
    assert alert.expression == "job:error_ratio:rate1m > 0.05"


def test_key_falls_back_to_label_hash():
    when = "2026-12-01T10:00:00Z"
    a = Alert(labels={"alertname": "X", "service": "y"}, startsAt=when)
    b = Alert(labels={"service": "y", "alertname": "X"}, startsAt=when)
    assert a.key == b.key


def test_refiring_alert_is_a_new_incident():
    first = Alert(fingerprint="f1", startsAt="2026-12-01T10:00:00Z")
    repeat = Alert(fingerprint="f1", startsAt="2026-12-01T10:00:00Z")
    refired = Alert(fingerprint="f1", startsAt="2026-12-01T10:20:00Z")
    assert first.key == repeat.key != refired.key


def test_service_falls_back_through_labels():
    assert Alert(labels={"job": "api"}).service == "api"
    assert Alert(labels={}).service == "unknown"


def test_redact_secrets_and_personal_data():
    text = (
        "login ok for jane.doe@example.com token=abc123secret "
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N "
        "postgres://app:hunter2@db:5432/payments key AKIAABCDEFGHIJKLMNOP card 4111 1111 1111 1111 "
        "slack xoxb-1234567890-abcdefghij"
    )
    out = redact(text)
    for secret in [
        "jane.doe@example.com",
        "abc123secret",
        "hunter2",
        "AKIAABCDEFGHIJKLMNOP",
        "4111 1111 1111 1111",
        "xoxb-1234567890",
        "eyJhbGciOiJIUzI1NiJ9",
    ]:
        assert secret not in out
    assert "postgres://app:[REDACTED]@db:5432" in out


def test_redact_keeps_timestamps_and_ids_that_fail_luhn():
    assert redact("order 1733065200123 took 52ms") == "order 1733065200123 took 52ms"
