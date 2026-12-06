"""实时日志缓冲区：把 Python logging 收集起来供网页 SSE 拉取。"""
from __future__ import annotations

import logging
import queue
from collections import deque
from typing import Iterator

MAX_LINES = 500


class LogBuffer(logging.Handler):
    def __init__(self, capacity: int = MAX_LINES) -> None:
        super().__init__()
        self._lines: deque[str] = deque(maxlen=capacity)
        self._subscribers: set[queue.Queue] = set()
        self._fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s", "%H:%M:%S")

    def emit(self, record: logging.LogRecord) -> None:
        line = self._fmt.format(record)
        self._lines.append(line)
        for q in list(self._subscribers):
            try:
                q.put_nowait(line)
            except queue.Full:
                pass

    def history(self) -> list[str]:
        return list(self._lines)

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=200)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        self._subscribers.discard(q)


log_buffer = LogBuffer()


def install() -> None:
    """把根 logger 接到缓冲区，并保留控制台输出。"""
    root = logging.getLogger()
    if log_buffer in root.handlers:
        return
    log_buffer.setLevel(logging.INFO)
    root.addHandler(log_buffer)
    root.setLevel(logging.INFO)
    logging.getLogger("src").info("日志已接入网页")


def stream() -> Iterator[str]:
    """SSE 流：先吐历史，再实时推送。"""
    q = log_buffer.subscribe()
    try:
        for line in log_buffer.history():
            yield f"data: {line}\n\n"
        while True:
            try:
                line = q.get(timeout=15)
                yield f"data: {line}\n\n"
            except queue.Empty:
                yield ": keepalive\n\n"
    finally:
        log_buffer.unsubscribe(q)
