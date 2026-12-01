from __future__ import annotations

from typing import Protocol

from ..models import AnalysisResult, IncidentContext


class Notifier(Protocol):
    name: str

    async def post(self, context: IncidentContext, result: AnalysisResult, postmortem: str) -> str:
        """Deliver the analysis (and postmortem draft); return a reference such as a Slack ts."""
        ...


from .console import ConsoleNotifier  # noqa: E402
from .slack import SlackNotifier, build_blocks  # noqa: E402

__all__ = ["ConsoleNotifier", "Notifier", "SlackNotifier", "build_blocks"]
