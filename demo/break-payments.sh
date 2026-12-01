#!/usr/bin/env bash
# Simulate a bad release: send a signed GitHub "workflow_run completed" webhook announcing a
# deploy of payments-api, then switch the service into the failure that deploy "caused".
#
#   ./demo/break-payments.sh              db_pool scenario (default)
#   ./demo/break-payments.sh slow_upstream
#   ./demo/break-payments.sh none         recover
set -euo pipefail

MODE="${1:-db_pool}"
COPILOT="${COPILOT_URL:-http://localhost:8085}"
PAYMENTS="${PAYMENTS_URL:-http://localhost:8000}"
SECRET="${GITHUB_WEBHOOK_SECRET:-local-demo-secret}"

case "$MODE" in
  db_pool)       TITLE="payments-api v1.4.2: tune connection pool (max_size 20 -> 2)" ;;
  slow_upstream) TITLE="payments-api v1.4.3: switch card authorisation to new network endpoint" ;;
  none)          curl -fsS -X POST "$PAYMENTS/chaos/none"; echo; exit 0 ;;
  *) echo "usage: $0 [db_pool|slow_upstream|none]" >&2; exit 2 ;;
esac

NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
SHA="$(openssl rand -hex 20)"
BODY=$(cat <<JSON
{"action":"completed","repository":{"full_name":"demo/payments-api"},
 "workflow_run":{"name":"deploy-production","display_title":"$TITLE","head_sha":"$SHA",
 "head_branch":"main","actor":{"login":"release-bot"},"conclusion":"success",
 "html_url":"https://github.com/demo/payments-api/actions/runs/1","updated_at":"$NOW"}}
JSON
)
SIG="sha256=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$SECRET" | awk '{print $NF}')"

echo "-> deploy event: $TITLE"
curl -fsS -X POST "$COPILOT/webhooks/github" \
  -H "Content-Type: application/json" -H "X-GitHub-Event: workflow_run" \
  -H "X-Hub-Signature-256: $SIG" --data-binary "$BODY"
echo

echo "-> chaos mode: $MODE"
curl -fsS -X POST "$PAYMENTS/chaos/$MODE"
echo
echo "Alert fires in ~45s. Watch: docker compose logs -f copilot"
