"""Bounded worker pool for blocking diagnostic engines.

SNI, WebSocket and similar engines are synchronous.  They run in a dedicated
small pool, not the default asyncio executor, so a burst cannot starve normal
Telegram handler work.  A semaphore also caps the number of active jobs.
"""
import asyncio
from concurrent.futures import ThreadPoolExecutor

from config.settings import Config

_MAX_WORKERS = max(1, min(Config.MAX_CONCURRENCY, 8))
_EXECUTOR = ThreadPoolExecutor(max_workers=_MAX_WORKERS, thread_name_prefix="hostintel-diag")
_semaphores = {}


def _sem():
    loop = asyncio.get_running_loop()
    key = id(loop)
    sem = _semaphores.get(key)
    if sem is None:
        sem = asyncio.Semaphore(_MAX_WORKERS)
        _semaphores[key] = sem
    return sem


async def run_diagnostic(fn, *args, **kwargs):
    """Run a blocking diagnostic function off the event loop.

    Concurrency is bounded by ``Config.MAX_CONCURRENCY``.  Waiting for a slot
    is cancellable.  A running worker cannot be force-stopped, but every
    engine has socket timeouts.
    """
    from functools import partial

    loop = asyncio.get_running_loop()
    async with _sem():
        call = partial(fn, *args, **kwargs) if kwargs else partial(fn, *args)
        return await loop.run_in_executor(_EXECUTOR, call)


def pool_info():
    return {
        "max_workers": _MAX_WORKERS,
        "threads": [t.name for t in _EXECUTOR._threads],
    }
