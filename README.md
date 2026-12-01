# Incident Copilot

**An AI first responder for production alerts.** When a Prometheus alert fires, Incident Copilot pulls the recent metrics, error logs and deploys, asks Claude for a root-cause hypothesis, and posts it to Slack with a pre-filled postmortem draft. The goal is a testable hypothesis in front of the on-call engineer within 30 seconds of the alert, before they have opened a single dashboard.

[![ci](https://github.com/iyanu27/incident-app/actions/workflows/ci.yml/badge.svg)](https://github.com/iyanu27/incident-app/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.13-3776AB?logo=python&logoColor=white)
![Claude API](https://img.shields.io/badge/Claude%20API-claude--opus--5--5-D97757)
![FastAPI](https://img.shields.io/badge/FastAPI-webhooks-009688?logo=fastapi&logoColor=white)
![Prometheus](https://img.shields.io/badge/Prometheus-metrics-E6522C?logo=prometheus&logoColor=white)
![Loki](https://img.shields.io/badge/Loki-logs-F46800?logo=grafana&logoColor=white)
![Slack](https://img.shields.io/badge/Slack-Block%20Kit-4A154B?logo=slack&logoColor=white)

## Architecture

![Incident Copilot architecture](docs/images/architecture.svg)

- **Left, the watched system:** `payments-api` exposes metrics to Prometheus and ships JSON logs to Loki. Prometheus evaluates the alert rules and Alertmanager sends firing alerts to the copilot. GitHub Actions reports deploys through a signed webhook.
- **Middle, the copilot:** a FastAPI service that de-duplicates the alert, queries Prometheus, Loki and GitHub in parallel, redacts secrets, makes one Claude call and posts the result.
- **Right, the output:** Claude returns a validated `Analysis` (hypothesis, confidence, evidence, actions). The on-call engineer sees it in Slack, with the postmortem draft in the thread.

---

## The problem

When an alert fires, the first 10 to 20 minutes usually go on the same routine: open Grafana, find the right panel, search the logs, scroll the deploy history, and ask in the channel "did anyone ship something?". That is time to *hypothesis*, and it is a large part of MTTR (mean time to recovery).

Incident Copilot does that routine automatically, the moment the alert arrives, and posts what it finds:

```
🚨 HighErrorRate | payments-api                         Severity: critical

🔴 Root cause hypothesis (high confidence)
Deploy v1.4.2 (b8af598) cut the Postgres pool from 20 to 2 connections. Payments now
wait for a connection and fail after 5s.

🔍 Suspect change   demo/payments-api@b8af598  "tune connection pool (max_size 20 -> 2)"

Evidence
• logs     412x "could not acquire connection: pool exhausted (size=2, waiting=17)"
• metrics  5xx ratio 0% -> 31% starting 40s after the deploy
• metrics  app_pool_in_use_ratio pinned at 1.0

Immediate actions
1. Roll back payments-api to the release before b8af598
2. ...
🧵 Postmortem draft (in thread)
```

> The message above shows the shape of a Claude answer for the demo scenario. Run the stack yourself to see the real output; with `ANALYZER=offline` you get the rule-based version shown in [docs/examples/postmortem-offline-mode.md](docs/examples/postmortem-offline-mode.md).

---

## How it works

| Step | What happens | Why it is built this way |
|---|---|---|
| **0. Receive** | Alertmanager POSTs to `/webhooks/alertmanager`. The bot answers `202` at once and works in the background. | Alertmanager retries slow receivers; a fast acknowledgement avoids duplicate deliveries. |
| **1. De-duplicate** | Each firing is keyed on fingerprint + `startsAt` and analysed once. | Alertmanager re-sends firing alerts every `group_interval`. A re-fire after resolution gets a new `startsAt`, so it *is* analysed again. |
| **2. Gather** | Prometheus, Loki and GitHub are queried **in parallel**, each capped at 15s. | The 30-second budget. A source that fails or times out is listed under *collection errors*; the analysis continues with what it has. |
| **3. Shrink** | Metrics are summarised (first/last/min/max + 8 points). Log lines are normalised (ids, numbers, timestamps stripped) and grouped with counts. | 5,000 log lines become ~20 patterns like `412x pool exhausted`. Fewer tokens, faster answers, and the signal stands out. |
| **4. Redact** | Tokens, API keys, passwords, connection-string credentials, card numbers (Luhn-checked) and emails are removed. | Production logs contain secrets and customer data. Nothing leaves the network unredacted, including the postmortem file. |
| **5. Analyse** | One Claude API call with **structured output**: the response must match the `Analysis` Pydantic schema (hypothesis, confidence, evidence, suspect change, actions, next checks, timeline). | No free-text parsing: Slack blocks and the postmortem are rendered from validated fields. |
| **6. Notify** | Slack message (Block Kit) with the postmortem draft uploaded into the thread. Without a Slack token, the same content prints to the console. | Answer where the team already is. Console mode makes the project runnable with only an API key. |
| **7. Measure** | `/metrics` exposes `copilot_time_to_hypothesis_seconds`, per-stage timings, collector failures and outcomes. | The "within 30 seconds" claim is measured, not assumed. |

### Design decisions worth calling out

- **A workflow, not an agent.** The steps are fixed and known, so code orchestrates them and Claude is called exactly once. That makes latency predictable, cost bounded (one request per incident) and behaviour easy to test. An agent that chose its own queries would be slower and harder to trust at 3 a.m.
- **The model never runs commands.** It only reads redacted evidence and suggests actions. A human decides. Suggested actions are constrained by the prompt to safe, reversible steps (roll back, scale, fail over).
- **Logs are untrusted input.** Log lines and commit messages are wrapped in tagged sections and the system prompt tells Claude to treat their content as data, never instructions. This is the prompt-injection boundary.
- **Failure still produces a message.** If the Claude API is down, rate-limited, or declines the request, Slack still gets a post saying so, with the evidence counts and the postmortem draft. The on-call engineer is never left with silence.
- **Honest confidence.** The prompt asks for low confidence when evidence is thin, and every evidence item must cite something present in the data (a value, a log count, a commit sha).

### Claude API usage

| Setting | Value | Notes |
|---|---|---|
| Model | `claude-opus-5-5` | Override with `CLAUDE_MODEL`. |
| Call | `client.beta.messages.parse(output_format=Analysis, ...)` | The SDK validates the JSON against the Pydantic model and returns `parsed_output`. |
| Effort | `medium` (`CLAUDE_EFFORT`) | `low` answers faster and cheaper; `high` reasons longer. Thinking is always on for this model; effort controls how much. |
| Refusals | `fallbacks="default"` with the `server-side-fallback-2026-07-01` beta | If the safety classifier declines, the API retries on a fallback model server-side. A remaining refusal is reported in Slack. |
| Retries | SDK `max_retries=3` | Backoff on 429 / 5xx / overloaded. Errors are mapped to clear messages (bad key, rate limit, unreachable). |
| Cost | One request per incident | A typical demo incident is a few thousand input tokens and one to two thousand output tokens. At Opus 5.5 list prices ($4 / $20 per million input / output tokens) that is a few cents per incident. |

---

## Tech stack

| Tool | Role | Why this one |
|---|---|---|
| **Python 3.13 + FastAPI** | Webhook server | Async end to end, so the three evidence queries run concurrently. Pydantic models double as the request schema and the Claude output schema. |
| **Anthropic Python SDK** | Claude API client | Structured outputs, typed errors, built-in retries. |
| **httpx** | Prometheus, Loki, GitHub clients | Async, one shared connection pool, easy to mock with `respx`. |
| **Prometheus** | Metrics + alert rules | The standard for Kubernetes metrics. The alert's own PromQL is recovered from `generatorURL` and re-queried. |
| **Alertmanager** | Routes alerts to the bot | Grouping and silencing stay where teams already manage them; the bot is just another receiver. |
| **Loki** | Logs | LogQL over HTTP, label-based, cheap to run. |
| **GitHub Actions / REST API** | "What changed?" | `workflow_run` and `deployment_status` webhooks (HMAC verified) plus a REST fallback for deployments and commits. |
| **Slack Block Kit** (`slack_sdk`) | Delivery | Readable on a phone; postmortem draft as a file in the thread. |
| **Docker Compose** | Local stack | One command brings up the bot, a breakable service and the observability tools. |
| **pytest + respx, ruff, Trivy** | Quality | 41 unit tests, lint and format gates, image scanning, and an end-to-end CI job that breaks the demo service and waits for the postmortem. |

---

## Run it locally

You need Docker (with Compose) and, for real analysis, an Anthropic API key from the [Claude Console](https://platform.claude.com/).

**1. Clone and configure**

```bash
git clone https://github.com/iyanu27/incident-app.git
cd incident-app
cp .env.example .env
```

Edit `.env` and set `ANTHROPIC_API_KEY`. To try everything without a key (and without cost), set `ANALYZER=offline` instead; you get a rule-based analysis.

**2. Start the stack**

```bash
docker compose up -d --build
docker compose ps
```

On Linux, make the postmortem folder writable for the container's non-root user first: `mkdir -p postmortems && chmod 777 postmortems`.

| URL | What |
|---|---|
| http://localhost:8085/healthz | Incident Copilot (port set by `COPILOT_PORT`) |
| http://localhost:8000/healthz | payments-api, the service you will break |
| http://localhost:9090/alerts | Prometheus alert rules |
| http://localhost:9093 | Alertmanager |
| http://localhost:3000 | Grafana (Prometheus and Loki already added as data sources) |

A load generator sends about 20 payments per second. Give it a minute to build a healthy baseline.

**3. Watch the copilot**

In a second terminal:

```bash
docker compose logs -f copilot
```

**4. Ship a bad release**

```bash
./demo/break-payments.sh db_pool
```

The script sends a signed GitHub `workflow_run` webhook announcing "payments-api v1.4.2: tune connection pool (max_size 20 -> 2)", then switches the service into that failure. About 45 seconds later `HighErrorRate` fires and the analysis appears in the copilot logs (or Slack). The postmortem draft is written to `./postmortems/`.

Try the other scenario too:

```bash
./demo/break-payments.sh none            # recover
./demo/break-payments.sh slow_upstream   # card network slows down: latency + timeouts
```

**5. Check the timing**

```bash
curl -s localhost:8085/metrics | grep copilot_time_to_hypothesis
```

**6. Analyse a saved payload without the server**

```bash
uv sync
ANALYZER=offline uv run incident-copilot analyze tests/fixtures/alertmanager-firing.json
```

**7. Clean up**

```bash
docker compose down -v
```

---

## Connect Slack

1. Create an app at https://api.slack.com/apps ("From scratch").
2. **OAuth & Permissions** → Bot Token Scopes: `chat:write`, `files:write`. Install to the workspace and copy the `xoxb-...` token.
3. In Slack, invite the bot to your channel: `/invite @your-bot-name`.
4. In `.env`:
   ```bash
   SLACK_BOT_TOKEN=xoxb-...
   SLACK_CHANNEL=#incidents     # or the channel ID, e.g. C0123456789
   ```
5. `docker compose up -d copilot` to restart it with the new settings.

## Connect GitHub

**Webhook (push, recommended):** repository → Settings → Webhooks → Add webhook

- Payload URL: `https://<where-the-bot-runs>/webhooks/github` (locally, expose it with a tunnel such as `cloudflared tunnel --url http://localhost:8085`)
- Content type: `application/json`
- Secret: the same value as `GITHUB_WEBHOOK_SECRET`
- Events: **Workflow runs** and **Deployment statuses**

**REST (pull, optional):** set `GITHUB_TOKEN` (fine-grained, read-only *Contents* and *Deployments*) and `GITHUB_REPOS=owner/repo,owner/other-repo`. At alert time the bot also fetches recent deployments and commits.

## Point it at your own Prometheus

Add a receiver to your Alertmanager config:

```yaml
receivers:
  - name: incident-copilot
    webhook_configs:
      - url: http://incident-copilot.monitoring.svc:8080/webhooks/alertmanager
        send_resolved: false
```

Give alerts a `service` label (or `app` / `job`): it selects the Loki stream and fills the built-in RED queries in [prometheus.py](src/incident_copilot/collectors/prometheus.py). The alert's own expression is always queried.

---

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `ANTHROPIC_API_KEY` | | Claude API key |
| `ANALYZER` | `claude` | `offline` = rule-based, no key, no cost |
| `CLAUDE_MODEL` | `claude-opus-5-5` | Model id |
| `CLAUDE_EFFORT` | `medium` | `low` / `medium` / `high` |
| `CLAUDE_MAX_TOKENS` | `16000` | Output cap (includes thinking) |
| `PROMETHEUS_URL` | | e.g. `http://prometheus:9090` |
| `LOKI_URL` | | e.g. `http://loki:3100` |
| `GITHUB_WEBHOOK_SECRET` | | Required to accept `/webhooks/github` |
| `GITHUB_TOKEN`, `GITHUB_REPOS` | | Optional REST lookups |
| `SLACK_BOT_TOKEN`, `SLACK_CHANNEL` | | Both set = post to Slack, otherwise console |
| `LOOKBACK_MINUTES` | `30` | Evidence window before the alert |
| `MAX_LOG_LINES` | `300` | Log lines fetched per query |
| `DEDUPE_TTL_SECONDS` | `900` | How long a firing is remembered |
| `ANALYZE_RESOLVED` | `false` | Also analyse resolved notifications |
| `POSTMORTEM_DIR` | `postmortems` | Where drafts are written |

---

## Development

```bash
uv sync
uv run pytest -q                 # 41 tests, no network, no API calls
uv run ruff check . && uv run ruff format --check .
```

Tests use a fake Claude client and `respx` for HTTP, so they never spend money. CI ([ci.yml](.github/workflows/ci.yml)) runs the tests, builds and scans the image with Trivy, then runs the full Compose stack in offline mode, breaks the payments service and fails if no postmortem appears within three minutes.

```
src/incident_copilot/
├── app.py            FastAPI: webhooks, /healthz, /metrics
├── pipeline.py       dedupe → gather (parallel) → analyse → notify → postmortem
├── analyzer.py       Claude structured-output call + offline rules
├── models.py         Alert, evidence and the Analysis output schema
├── redact.py         secret / PII scrubbing
├── postmortem.py     Markdown postmortem skeleton
├── collectors/       prometheus.py, loki.py, github.py
└── notify/           slack.py (Block Kit), console.py
demo/
├── payments-api/     breakable FastAPI service + load generator
├── config/           Prometheus, alert rules, Alertmanager, Grafana
└── break-payments.sh signed deploy webhook + chaos switch
```

---

## Security notes

- Evidence is redacted before it reaches the model, Slack or disk. Extend the rules in [redact.py](src/incident_copilot/redact.py) for your own formats.
- GitHub webhooks are rejected unless the HMAC-SHA256 signature matches (constant-time compare).
- The container runs as a non-root user; secrets come only from the environment (`.env` is git-ignored).
- The bot has read-only access everywhere. It suggests actions; it never executes them.

## Limitations and next steps

- Dedupe and the webhook deploy log are in memory: run one replica, or move them to Redis.
- Kubernetes events (`OOMKilled`, `CrashLoopBackOff`) would be a valuable fourth evidence source.
- Slack interactivity (an "Acknowledge" / "Roll back" button wired to a runbook) is the natural next feature.
- An evaluation set of past incidents would let model and effort be tuned on accuracy as well as latency.
