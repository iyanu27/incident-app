"""Print the analysis to stdout. Used when Slack is not configured, and handy for demos."""

from __future__ import annotations

import sys
import textwrap
from typing import TextIO

from ..models import AnalysisResult, IncidentContext

ICON = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW"}


def format_text(context: IncidentContext, result: AnalysisResult) -> str:
    alert = context.alert
    lines = ["", "=" * 78, f"INCIDENT  {alert.name}  service={alert.service}  severity={alert.severity}"]
    a = result.analysis
    if a is None:
        lines += [
            "-" * 78,
            f"No analysis: {result.error}",
            f"Evidence gathered: {len(context.metrics)} metric series, "
            f"{len(context.logs)} log patterns, {len(context.deploys)} changes",
        ]
    else:
        wrap = lambda s, indent="  ": textwrap.fill(s, 76, initial_indent=indent, subsequent_indent=indent)  # noqa: E731
        lines += [
            "-" * 78,
            a.title,
            "",
            wrap(a.summary),
            "",
            f"Root cause hypothesis [{ICON[a.confidence.value]} confidence]:",
            wrap(a.root_cause_hypothesis),
            "",
        ]
        if a.suspect_change:
            lines += ["Suspect change:", wrap(a.suspect_change), ""]
        lines.append("Evidence:")
        lines += [wrap(f"- [{e.source.value}] {e.detail}") for e in a.evidence]
        lines += ["", "Immediate actions:"] + [
            wrap(f"{i}. {x}") for i, x in enumerate(a.immediate_actions, 1)
        ]
        lines += ["", "Next checks:"] + [wrap(f"- {x}") for x in a.next_checks]
    lines += ["-" * 78, footer(result), "=" * 78, ""]
    return "\n".join(lines)


def footer(result: AnalysisResult) -> str:
    parts = [f"analyzer={result.analyzer}"]
    if result.model:
        parts.append(f"model={result.model}")
    parts.append(f"took={result.duration_seconds}s")
    if result.input_tokens is not None:
        parts.append(f"tokens={result.input_tokens} in/{result.output_tokens} out")
    if result.request_id:
        parts.append(f"request_id={result.request_id}")
    return "  ".join(parts)


class ConsoleNotifier:
    name = "console"

    def __init__(self, stream: TextIO | None = None):
        self.stream = stream or sys.stdout

    async def post(self, context: IncidentContext, result: AnalysisResult, postmortem: str) -> str:
        self.stream.write(format_text(context, result))
        self.stream.flush()
        return "console"
