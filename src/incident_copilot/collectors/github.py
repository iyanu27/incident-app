"""What changed recently: GitHub deployments, finished workflow runs and commits.

Two paths feed this:
  * push   GitHub sends `workflow_run` / `deployment_status` webhooks to /webhooks/github;
           they are kept in `DeployLog` (signature-checked, in memory, bounded).
  * pull   at alert time the REST API is asked for recent deployments and commits, so the bot
           also works when webhooks are not configured.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
from collections import deque
from datetime import UTC, datetime

import httpx

from ..models import Deploy

API = "https://api.github.com"


def verify_signature(secret: str, body: bytes, signature_header: str | None) -> bool:
    """Check X-Hub-Signature-256 in constant time."""
    if not secret or not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header.removeprefix("sha256="))


def _parse_time(value: str | None) -> datetime:
    if not value:
        return datetime.now(UTC)
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def deploy_from_webhook(event: str, payload: dict) -> Deploy | None:
    """Turn a GitHub webhook into a Deploy, or None if the event is not interesting."""
    repo = payload.get("repository", {}).get("full_name", "")
    if event == "workflow_run" and payload.get("action") == "completed":
        run = payload["workflow_run"]
        return Deploy(
            source="github-webhook",
            repo=repo,
            title=f"{run.get('name', 'workflow')}: {run.get('display_title', '')}".strip(": "),
            sha=run.get("head_sha", "")[:12],
            ref=run.get("head_branch", ""),
            actor=(run.get("actor") or {}).get("login", ""),
            status=run.get("conclusion") or "",
            url=run.get("html_url", ""),
            at=_parse_time(run.get("updated_at")),
        )
    if event == "deployment_status":
        status = payload["deployment_status"]
        deployment = payload["deployment"]
        return Deploy(
            source="github-webhook",
            repo=repo,
            title=f"deploy to {deployment.get('environment', '?')}: "
            f"{deployment.get('description') or deployment.get('ref', '')}",
            sha=deployment.get("sha", "")[:12],
            ref=deployment.get("ref", ""),
            actor=(deployment.get("creator") or {}).get("login", ""),
            status=status.get("state", ""),
            url=status.get("target_url") or deployment.get("url", ""),
            at=_parse_time(status.get("created_at")),
        )
    return None


class DeployLog:
    """Recent deploy events received by webhook. Bounded so it cannot grow without limit."""

    def __init__(self, maxlen: int = 500):
        self._events: deque[Deploy] = deque(maxlen=maxlen)

    def add(self, deploy: Deploy) -> None:
        self._events.append(deploy)

    def between(self, start: datetime, end: datetime) -> list[Deploy]:
        return [d for d in self._events if start <= d.at <= end]


class GitHubCollector:
    name = "github"

    def __init__(
        self,
        client: httpx.AsyncClient,
        deploy_log: DeployLog,
        token: str = "",
        repos: list[str] | None = None,
    ):
        self.client = client
        self.deploy_log = deploy_log
        self.token = token
        self.repos = repos or []

    @property
    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    async def _repo_changes(self, repo: str, start: datetime) -> list[Deploy]:
        since = start.isoformat().replace("+00:00", "Z")
        deployments, commits = await asyncio.gather(
            self.client.get(
                f"{API}/repos/{repo}/deployments", headers=self._headers, params={"per_page": 20}
            ),
            self.client.get(
                f"{API}/repos/{repo}/commits", headers=self._headers, params={"since": since, "per_page": 20}
            ),
        )
        deployments.raise_for_status()
        commits.raise_for_status()

        found: list[Deploy] = []
        for d in deployments.json():
            at = _parse_time(d.get("created_at"))
            if at >= start:
                found.append(
                    Deploy(
                        source="github-api",
                        repo=repo,
                        title=f"deploy to {d.get('environment', '?')}: "
                        f"{d.get('description') or d.get('ref', '')}",
                        sha=d.get("sha", "")[:12],
                        ref=d.get("ref", ""),
                        actor=(d.get("creator") or {}).get("login", ""),
                        url=d.get("url", ""),
                        at=at,
                    )
                )
        for c in commits.json():
            commit = c.get("commit", {})
            found.append(
                Deploy(
                    source="github-api",
                    repo=repo,
                    title="commit: " + commit.get("message", "").splitlines()[0][:120],
                    sha=c.get("sha", "")[:12],
                    actor=(c.get("author") or {}).get("login") or commit.get("author", {}).get("name", ""),
                    url=c.get("html_url", ""),
                    at=_parse_time(commit.get("committer", {}).get("date")),
                )
            )
        return found

    async def collect(self, start: datetime, end: datetime) -> list[Deploy]:
        changes = self.deploy_log.between(start, end)
        if self.repos:
            for batch in await asyncio.gather(*(self._repo_changes(r, start) for r in self.repos)):
                changes.extend(batch)
        # Newest first; the same commit can arrive by webhook and API, keep one.
        seen: set[tuple[str, str, str]] = set()
        unique: list[Deploy] = []
        for d in sorted(changes, key=lambda d: d.at, reverse=True):
            key = (d.repo, d.sha, d.title)
            if key not in seen:
                seen.add(key)
                unique.append(d)
        return unique[:30]
