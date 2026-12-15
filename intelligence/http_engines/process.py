"""Process helpers shared by the external HTTP engines.

curl and the ProjectDiscovery binary are started without a shell, from a
minimal environment that cannot inherit a proxy or a credential variable, and
a cancelled coroutine kills its child instead of leaving it running.
"""
from __future__ import annotations

import asyncio
import os
import shutil

# Only these variables reach an engine process.  PROXY, HTTP(S)_PROXY, NETRC
# and every credential variable are deliberately excluded.
_SAFE_ENV = {
    "PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TZ",
    "SSL_CERT_FILE", "SSL_CERT_DIR",
}


def child_env():
    env = {key: value for key, value in os.environ.items() if key in _SAFE_ENV}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env["NO_COLOR"] = "1"
    return env


async def run_process(args, timeout, *, cwd=None, max_stdout=8_000_000,
                      env_extra=None):
    """Run one process.  Returns ``(stdout, stderr, exit_code, timed_out)``.

    ``exit_code`` is ``124`` when the deadline expired, matching the shell
    convention so callers can treat a timeout as a real outcome.  The process
    is killed on timeout and on cancellation.

    ``env_extra`` is merged *after* the safe environment is built, so an
    adapter can add a private configuration directory without ever inheriting
    a proxy or credential variable from the parent process.
    """
    env = child_env()
    for key, value in (env_extra or {}).items():
        env[str(key)] = str(value)
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
        cwd=cwd,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        _kill(proc)
        try:
            await asyncio.wait_for(proc.wait(), timeout=3)
        except Exception:
            pass
        return b"", b"engine timeout", 124, True
    except asyncio.CancelledError:
        _kill(proc)
        raise
    return (
        _limit(stdout, max_stdout),
        _limit(stderr, 262_144),
        proc.returncode if proc.returncode is not None else 1,
        False,
    )


def _limit(data, maximum):
    data = data or b""
    return data[:maximum]


def _kill(proc):
    try:
        proc.kill()
    except ProcessLookupError:
        pass
    except Exception:
        pass


def cleanup(directory):
    try:
        shutil.rmtree(directory, ignore_errors=True)
    except Exception:
        pass


def read_limited(path, limit):
    """Read at most ``limit`` bytes to keep a large body out of memory."""
    try:
        with open(path, "rb") as handle:
            return handle.read(max(0, int(limit)))
    except OSError:
        return b""
