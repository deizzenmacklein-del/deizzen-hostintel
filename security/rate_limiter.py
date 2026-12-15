"""Simple in-memory rate limiter."""
import time
from collections import defaultdict, deque
from config.settings import Config

_buckets = defaultdict(lambda: deque())


def check_rate_limit(key, limit_per_minute):
    now = time.time()
    window = 60.0
    q = _buckets[key]
    while q and q[0] < now - window:
        q.popleft()
    if len(q) >= limit_per_minute:
        return False
    q.append(now)
    return True


def reset(key):
    _buckets.pop(key, None)
