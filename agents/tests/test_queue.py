import json

import redis

from agents.common import queue as queue_module
from agents.common.queue import Queue


class FakeRedis:
    """Hands out one batch of stream entries and records the acknowledged ids."""

    def __init__(self, entries):
        self.batches = [[("flows", entries)]]
        self.acked = []

    def xgroup_create(self, *args, **kwargs):
        pass

    def xreadgroup(self, *args, **kwargs):
        batch = self.batches.pop(0) if self.batches else []
        if isinstance(batch, Exception):
            raise batch
        return batch

    def xack(self, stream, group, entry_id):
        self.acked.append(entry_id)


def test_malformed_entries_are_skipped_and_acknowledged():
    queue = Queue(group="test", consumer="test-1")
    queue.r = FakeRedis(
        [
            ("1-0", {"json": "{not json"}),
            ("2-0", {"other": "field"}),
            ("3-0", {"json": json.dumps({"flow_id": "ok"})}),
        ]
    )
    stream = queue.consume("flows")
    assert next(stream) == ("3-0", {"flow_id": "ok"})
    assert queue.r.acked == ["1-0", "2-0"]


def test_a_read_timeout_or_lost_connection_does_not_end_the_consumer(monkeypatch):
    monkeypatch.setattr(queue_module, "RETRY_SECONDS", 0)
    queue = Queue(group="test", consumer="test-1")
    queue.r = FakeRedis([("1-0", {"json": json.dumps({"flow_id": "ok"})})])
    queue.r.batches = [
        redis.TimeoutError("Timeout reading from socket"),  # idle stream
        redis.ConnectionError("Connection refused"),  # redis restarting
        None,  # no new entries
        *queue.r.batches,
    ]
    assert next(queue.consume("flows")) == ("1-0", {"flow_id": "ok"})


def test_socket_timeout_is_longer_than_the_blocking_read():
    queue = Queue(group="test", consumer="test-1")
    socket_timeout = queue.r.connection_pool.connection_kwargs["socket_timeout"]
    default_block_seconds = Queue.consume.__defaults__[0] / 1000
    assert socket_timeout > default_block_seconds
