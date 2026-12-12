"""Sliding-window rate limiter protecting authentication endpoints against brute-force attacks."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from threading import Lock

from fastapi import Depends, HTTPException, Request, status

from app.core.config import Settings, get_settings
from app.core.roles import UserRole
from app.core.session_auth import get_auth_store


class SlidingWindowRateLimiter:
    def __init__(self) -> None:
        self._lock = Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check_and_record(self, bucket: str, *, window_seconds: int, max_attempts: int) -> bool:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            q = self._hits[bucket]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= max_attempts:
                return False
            q.append(now)
            return True

    def reset_for_tests(self) -> None:
        with self._lock:
            self._hits.clear()


_rate_limiter = SlidingWindowRateLimiter()


def get_auth_rate_limiter() -> SlidingWindowRateLimiter:
    return _rate_limiter


def rate_limit_auth_endpoint(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> None:
    client_host = request.client.host if request.client and request.client.host else "unknown"
    bucket = f"{request.url.path}:{client_host}"
    allowed = _rate_limiter.check_and_record(
        bucket,
        window_seconds=settings.auth_rate_limit_window_seconds,
        max_attempts=settings.auth_rate_limit_max_attempts,
    )
    if not allowed:
        get_auth_store().record_audit(
            actor_uid=client_host,
            actor_role=UserRole.QUESTION_SETTER,
            action="AUTH_RATE_LIMIT_EXCEEDED",
            resource_id=request.url.path,
            outcome="denied",
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many authentication attempts. Please wait and try again.",
        )
