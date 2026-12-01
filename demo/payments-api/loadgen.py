"""Steady background traffic (about 20 payments per second) so the metrics have something to show."""

import asyncio
import os
import random

import httpx

TARGET = os.environ.get("TARGET", "http://payments-api:8000")
RPS = float(os.environ.get("RPS", "20"))


async def one(client: httpx.AsyncClient) -> None:
    try:
        await client.post(f"{TARGET}/pay", params={"amount": round(random.uniform(5, 500), 2)})
    except httpx.HTTPError:
        pass


async def main() -> None:
    in_flight: set[asyncio.Task] = set()
    async with httpx.AsyncClient(timeout=5) as client:
        while True:
            task = asyncio.create_task(one(client))
            in_flight.add(task)
            task.add_done_callback(in_flight.discard)
            await asyncio.sleep(1 / RPS)


if __name__ == "__main__":
    asyncio.run(main())
