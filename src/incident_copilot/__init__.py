"""Incident Copilot: posts a root-cause hypothesis to Slack within seconds of an alert firing.

Commands:
  incident-copilot serve                  run the webhook server (default)
  incident-copilot analyze alert.json     analyse one Alertmanager payload and exit
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
from pathlib import Path

__version__ = "0.1.0"


def _analyze_file(path: Path) -> int:
    import httpx

    from .app import build_pipeline
    from .collectors import DeployLog
    from .config import Settings
    from .models import AlertmanagerPayload

    settings = Settings.from_env()
    payload = AlertmanagerPayload.model_validate(json.loads(path.read_text()))

    async def run() -> int:
        async with httpx.AsyncClient(timeout=10.0) as http:
            pipeline = build_pipeline(settings, http, DeployLog())
            results = [await pipeline.handle(a) for a in payload.alerts if pipeline.should_handle(a)]
        return 0 if results and all(r.analysis for r in results) else 1

    return asyncio.run(run())


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="incident-copilot", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command")
    serve = sub.add_parser("serve", help="run the webhook server")
    serve.add_argument("--host", default=os.environ.get("HOST", "0.0.0.0"))  # noqa: S104 - container
    serve.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    analyze = sub.add_parser("analyze", help="analyse one Alertmanager webhook payload file")
    analyze.add_argument("payload", type=Path)
    args = parser.parse_args()

    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )

    logging.getLogger("httpx").setLevel(logging.WARNING)

    if args.command == "analyze":
        raise SystemExit(_analyze_file(args.payload))

    import uvicorn

    from .app import create_app

    uvicorn.run(
        create_app(),
        host=getattr(args, "host", "0.0.0.0"),  # noqa: S104
        port=getattr(args, "port", 8080),
        log_level="info",
        access_log=False,
    )
