import logging
import time

from agents.common.queue import Queue

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")


class BaseAgent:
    """Consume one stream, process each message, optionally publish to the next stream."""

    name = "base"
    input_stream: str | None = None
    output_stream: str | None = None

    def __init__(self):
        self.log = logging.getLogger(self.name)
        self.q = Queue(group=self.name, consumer=f"{self.name}-1")

    def handle(self, message: dict) -> dict | None:  # override
        raise NotImplementedError

    def run(self):
        self.log.info("starting (input=%s output=%s)", self.input_stream, self.output_stream)
        if self.input_stream is None:
            self.produce()
            return
        for _, message in self.q.consume(self.input_stream):
            try:
                out = self.handle(message)
                if out is not None and self.output_stream:
                    self.q.publish(self.output_stream, out)
            except Exception:  # keep the worker alive, log the failure
                self.log.exception("failed to handle message")

    def produce(self):
        """For source agents (no input stream): poll a data source and publish."""
        while True:
            time.sleep(5)
