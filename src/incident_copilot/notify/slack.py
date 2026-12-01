"""Post the analysis to Slack with Block Kit; the postmortem draft goes in the thread.

Needs a bot token (xoxb-...) with the chat:write and files:write scopes, and the bot invited
to the channel.
"""

from __future__ import annotations

from slack_sdk.web.async_client import AsyncWebClient

from ..models import AnalysisResult, IncidentContext
from .console import footer

CONFIDENCE_EMOJI = {"high": ":red_circle:", "medium": ":large_orange_circle:", "low": ":white_circle:"}
MAX_TEXT = 2900  # Slack section text limit is 3000 characters


def _section(text: str) -> dict:
    return {"type": "section", "text": {"type": "mrkdwn", "text": text[:MAX_TEXT]}}


def _list(items: list[str], numbered: bool = False) -> str:
    return "\n".join(f"{i}. {x}" if numbered else f"• {x}" for i, x in enumerate(items, 1)) or "_none_"


def build_blocks(context: IncidentContext, result: AnalysisResult) -> list[dict]:
    alert = context.alert
    header = f":rotating_light: {alert.name} | {alert.service}"[:150]
    blocks: list[dict] = [
        {"type": "header", "text": {"type": "plain_text", "text": header}},
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": f"*Severity:* {alert.severity}   *Started:* "
                    f"<!date^{int(alert.starts_at.timestamp())}^{{time}}|{alert.starts_at:%H:%M} UTC>",
                }
            ],
        },
    ]
    a = result.analysis
    if a is None:
        blocks.append(
            _section(
                f":warning: *No AI analysis:* {result.error}\n"
                f"Gathered {len(context.metrics)} metric series, {len(context.logs)} log patterns and "
                f"{len(context.deploys)} recent changes; the postmortem draft in the thread lists them."
            )
        )
    else:
        blocks += [
            _section(f"*{a.title}*\n{a.summary}"),
            _section(
                f"{CONFIDENCE_EMOJI[a.confidence.value]} *Root cause hypothesis "
                f"({a.confidence.value} confidence)*\n{a.root_cause_hypothesis}"
            ),
        ]
        if a.suspect_change:
            blocks.append(_section(f":mag: *Suspect change*\n{a.suspect_change}"))
        blocks += [
            _section("*Evidence*\n" + _list([f"`{e.source.value}` {e.detail}" for e in a.evidence])),
            _section("*Immediate actions*\n" + _list(a.immediate_actions, numbered=True)),
            _section("*Next checks*\n" + _list(a.next_checks)),
        ]
    if alert.generator_url:
        blocks.append(
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Open alert query"},
                        "url": alert.generator_url,
                    }
                ],
            }
        )
    blocks += [
        {"type": "divider"},
        {"type": "context", "elements": [{"type": "mrkdwn", "text": footer(result)}]},
    ]
    return blocks


class SlackNotifier:
    name = "slack"

    def __init__(self, token: str, channel: str, client: AsyncWebClient | None = None):
        self.client = client or AsyncWebClient(token=token)
        self.channel = channel

    async def post(self, context: IncidentContext, result: AnalysisResult, postmortem: str) -> str:
        a = result.analysis
        fallback = (
            f"{context.alert.name} on {context.alert.service}: "
            f"{a.root_cause_hypothesis if a else result.error}"
        )
        message = await self.client.chat_postMessage(
            channel=self.channel,
            text=fallback[:3000],
            blocks=build_blocks(context, result),
            unfurl_links=False,
        )
        ts = message["ts"]
        await self.client.files_upload_v2(
            channel=message["channel"],
            thread_ts=ts,
            content=postmortem,
            filename="postmortem-draft.md",
            title="Postmortem draft",
            initial_comment=":memo: Postmortem skeleton, pre-filled from the evidence above.",
        )
        return ts
