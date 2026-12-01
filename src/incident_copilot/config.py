"""Runtime settings, read once from environment variables.

Every integration is optional except the analyzer: with nothing but ANTHROPIC_API_KEY set,
the bot still answers alerts (console output, no logs/metrics/deploys). Each extra variable
switches on one more source of evidence.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _csv(value: str | None) -> list[str]:
    return [item.strip() for item in (value or "").split(",") if item.strip()]


def _bool(value: str | None, default: bool = False) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    # Analyzer -----------------------------------------------------------------------------
    # "claude" calls the Claude API; "offline" uses simple rules (no API key, no cost) so the
    # demo and CI run anywhere.
    analyzer: str = "claude"
    claude_model: str = "claude-opus-5-5"
    claude_effort: str = "medium"
    claude_max_tokens: int = 16000
    claude_timeout_seconds: float = 120.0

    # Evidence sources --------------------------------------------------------------------
    prometheus_url: str = ""
    loki_url: str = ""
    github_token: str = ""
    github_repos: list[str] = field(default_factory=list)
    github_webhook_secret: str = ""
    lookback_minutes: int = 30
    max_log_lines: int = 300

    # Where the answer goes ----------------------------------------------------------------
    slack_bot_token: str = ""
    slack_channel: str = ""
    postmortem_dir: Path = Path("postmortems")

    # Behaviour ----------------------------------------------------------------------------
    dedupe_ttl_seconds: int = 900
    analyze_resolved: bool = False

    @classmethod
    def from_env(cls) -> Settings:
        env = os.environ
        return cls(
            analyzer=env.get("ANALYZER", "claude").strip().lower(),
            claude_model=env.get("CLAUDE_MODEL", cls.claude_model),
            claude_effort=env.get("CLAUDE_EFFORT", cls.claude_effort),
            claude_max_tokens=int(env.get("CLAUDE_MAX_TOKENS", cls.claude_max_tokens)),
            claude_timeout_seconds=float(env.get("CLAUDE_TIMEOUT_SECONDS", cls.claude_timeout_seconds)),
            prometheus_url=env.get("PROMETHEUS_URL", "").rstrip("/"),
            loki_url=env.get("LOKI_URL", "").rstrip("/"),
            github_token=env.get("GITHUB_TOKEN", ""),
            github_repos=_csv(env.get("GITHUB_REPOS")),
            github_webhook_secret=env.get("GITHUB_WEBHOOK_SECRET", ""),
            lookback_minutes=int(env.get("LOOKBACK_MINUTES", cls.lookback_minutes)),
            max_log_lines=int(env.get("MAX_LOG_LINES", cls.max_log_lines)),
            slack_bot_token=env.get("SLACK_BOT_TOKEN", ""),
            slack_channel=env.get("SLACK_CHANNEL", ""),
            postmortem_dir=Path(env.get("POSTMORTEM_DIR", "postmortems")),
            dedupe_ttl_seconds=int(env.get("DEDUPE_TTL_SECONDS", cls.dedupe_ttl_seconds)),
            analyze_resolved=_bool(env.get("ANALYZE_RESOLVED")),
        )

    @property
    def slack_enabled(self) -> bool:
        return bool(self.slack_bot_token and self.slack_channel)
