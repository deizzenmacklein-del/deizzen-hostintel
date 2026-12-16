"""In-process registry for foreground scans.

Foreground scans run inside the bot process and usually have no worker_id in
``scan_jobs``.  This registry lets the scheduler heartbeat distinguish a live
foreground task from an orphaned RUNNING row after an unexpected task loss.
A missing process is handled by startup recovery.
"""
import asyncio
from contextlib import contextmanager

_ACTIVE = {}


def register_foreground_job(job_id, task=None):
    """Mark one foreground scan as active in the current process."""
    try:
        task = task or asyncio.current_task()
    except RuntimeError:
        task = None
    _ACTIVE[str(job_id)] = task


def unregister_foreground_job(job_id):
    """Remove one foreground scan from the active registry."""
    _ACTIVE.pop(str(job_id), None)


def active_foreground_jobs():
    """Return job IDs whose foreground task is still alive."""
    finished = [
        job_id for job_id, task in _ACTIVE.items()
        if task is not None and task.done()
    ]
    for job_id in finished:
        _ACTIVE.pop(job_id, None)
    return set(_ACTIVE)


@contextmanager
def track_foreground_job(job_id):
    """Register a foreground job for the duration of a block."""
    register_foreground_job(job_id)
    try:
        yield
    finally:
        unregister_foreground_job(job_id)
