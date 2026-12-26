"""Small in-memory sliding-window limiter (per process)."""
import time
from collections import defaultdict, deque
from threading import Lock

from fastapi import Depends, HTTPException, Request

from ..models.entities import User
from .auth import current_user

_hits: dict[str, deque] = defaultdict(deque)
_lock = Lock()


def reset() -> None:
    with _lock:
        _hits.clear()


def _check(key: str, limit: int, window: int = 60) -> None:
    now = time.monotonic()
    with _lock:
        if len(_hits) > 10_000:
            for stale in [k for k, q in _hits.items() if not q or now - q[-1] > window]:
                del _hits[stale]
        queue = _hits[key]
        while queue and now - queue[0] > window:
            queue.popleft()
        if len(queue) >= limit:
            raise HTTPException(429, "Too many requests. Wait a minute and try again.",
                                headers={"Retry-After": str(window)})
        queue.append(now)


def limit_auth(request: Request) -> None:
    client = request.client.host if request.client else "unknown"
    _check(f"auth:{client}", limit=10)


def limit_scans(user: User = Depends(current_user)) -> None:
    _check(f"scan:{user.id}", limit=30)
