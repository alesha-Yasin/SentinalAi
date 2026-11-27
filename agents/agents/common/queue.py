"""Thin wrapper over Redis streams used by every agent.

Streams: flows -> alerts -> incidents -> explained -> actions ; feedback (dashboard -> learning).
"""

import json
import logging
import time

import redis

from agents.common.settings import settings

log = logging.getLogger("queue")

# Recent redis-py versions time out a socket read after 5 s by default, which is exactly how long
# consume() waits for new entries. The socket timeout must be longer than that blocking read.
SOCKET_TIMEOUT_SECONDS = 30
RETRY_SECONDS = 1


class Queue:
    def __init__(self, group: str, consumer: str):
        self.r = redis.Redis.from_url(
            settings.redis_url, decode_responses=True, socket_timeout=SOCKET_TIMEOUT_SECONDS
        )
        self.group, self.consumer = group, consumer

    def publish(self, stream: str, message: dict) -> str:
        return self.r.xadd(stream, {"json": json.dumps(message, default=str)}, maxlen=100_000)

    def ensure_group(self, stream: str):
        try:
            self.r.xgroup_create(stream, self.group, id="$", mkstream=True)
        except redis.ResponseError as e:  # BUSYGROUP = already exists
            if "BUSYGROUP" not in str(e):
                raise

    def consume(self, stream: str, block_ms: int = 5000):
        """Yield (entry_id, message) forever.

        A malformed entry is logged, acknowledged and skipped. A read that times out or loses the
        connection is retried, so an idle stream or a Redis restart does not end the consumer.
        """
        self.ensure_group(stream)
        while True:
            try:
                items = self.r.xreadgroup(self.group, self.consumer, {stream: ">"}, count=10, block=block_ms)
            except (redis.ConnectionError, redis.TimeoutError) as e:
                log.warning("reading stream %s failed (%s), retrying", stream, e)
                time.sleep(RETRY_SECONDS)
                continue
            for _, entries in items or []:
                for entry_id, data in entries:
                    try:
                        message = json.loads(data["json"])
                    except (KeyError, TypeError, ValueError) as e:
                        log.warning("skipping malformed entry %s on stream %s: %s", entry_id, stream, e)
                        self.r.xack(stream, self.group, entry_id)
                        continue
                    yield entry_id, message
                    self.r.xack(stream, self.group, entry_id)
