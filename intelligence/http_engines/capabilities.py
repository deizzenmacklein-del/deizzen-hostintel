"""Detect the available HTTP engines and their exact versions.

Priority 1 is curl (libcurl) for detailed investigation.  Priority 2 is
ProjectDiscovery httpx for batch probing.  The embedded asynchronous engine is
the application fallback.

ProjectDiscovery httpx is a Go binary, not the Python package of the same name.
It is therefore only accepted from its dedicated path
(``/opt/deizzen-hostintel/bin/pd-httpx``), from the explicit
``DEIZZEN_PD_HTTPX_BIN`` override, or from a PATH entry whose ``-version``
output really identifies ProjectDiscovery.  A Python ``httpx`` console script is
never used as a batch probe.
"""
from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess

from intelligence.http_engines.evidence import (
    ENGINE_ASYNC, ENGINE_CURL, ENGINE_PD_HTTPX, PROFILE_BATCH, PROFILE_DETAIL,
    PROFILE_EMBEDDED, now_iso,
)

PD_HTTPX_PATHS = (
    "/opt/deizzen-hostintel/bin/pd-httpx",
    "/usr/local/bin/pd-httpx",
)

TASK_ORDER = {
    "single": (ENGINE_CURL, ENGINE_ASYNC),
    "resource": (ENGINE_CURL, ENGINE_ASYNC),
    "redirects": (ENGINE_CURL, ENGINE_ASYNC),
    "batch": (ENGINE_PD_HTTPX, ENGINE_CURL),
    "embedded": (ENGINE_ASYNC,),
}

PROFILE_FOR_TASK = {
    "single": PROFILE_DETAIL,
    "resource": PROFILE_DETAIL,
    "redirects": PROFILE_DETAIL,
    "batch": PROFILE_BATCH,
    "embedded": PROFILE_EMBEDDED,
}

_version_cache = {}
_capability_cache = None


def _run(command, timeout=8):
    """Run a version probe without a shell and without user input."""
    try:
        proc = subprocess.run(
            list(command), capture_output=True, text=True, timeout=timeout,
        )
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    return (proc.stdout or "") + (proc.stderr or "")


def curl_path():
    override = os.getenv("DEIZZEN_CURL_BIN", "").strip()
    if override and os.path.isfile(override) and os.access(override, os.X_OK):
        return override
    found = shutil.which("curl")
    if found:
        return found
    for candidate in ("/usr/bin/curl", "/usr/local/bin/curl", "/bin/curl"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def curl_version():
    if ENGINE_CURL in _version_cache:
        return _version_cache[ENGINE_CURL]
    path = curl_path()
    version = None
    if path:
        output = _run((path, "--version"))
        if output:
            match = re.search(r"curl\s+([0-9][0-9A-Za-z.\-]*)", output)
            if match:
                version = match.group(1)
    _version_cache[ENGINE_CURL] = version
    return version


def _pd_httpx_candidates():
    override = os.getenv("DEIZZEN_PD_HTTPX_BIN", "").strip()
    if override:
        yield override
    for candidate in PD_HTTPX_PATHS:
        yield candidate
    found = shutil.which("pd-httpx")
    if found:
        yield found


def _looks_like_projectdiscovery(output):
    """A real ProjectDiscovery httpx prints its project and version."""
    text = str(output or "")
    if not re.search(r"projectdiscovery|current version|httpx\s+v?\d+\.\d+", text, re.I):
        return False
    # A bare Python package version ("0.27.2") must not pass.
    stripped = text.strip()
    if re.fullmatch(r"\d+\.\d+(\.\d+)?", stripped):
        return False
    return True


def pd_httpx_info():
    """Return ``(path, version)`` for a verified ProjectDiscovery binary.

    ``(None, None)`` means the batch engine is not installed.  That is a normal,
    fully supported state: everything else keeps working without it.
    """
    if ENGINE_PD_HTTPX in _version_cache:
        return _version_cache[ENGINE_PD_HTTPX]
    result = (None, None)
    for candidate in _pd_httpx_candidates():
        if not candidate or not os.path.isfile(candidate):
            continue
        if not os.access(candidate, os.X_OK):
            continue
        output = _run((candidate, "-version"))
        if not output or not _looks_like_projectdiscovery(output):
            continue
        match = re.search(r"(?:httpx\s+version|current version|httpx)\s+v?([0-9][0-9A-Za-z.\-]*)",
                          output, re.I)
        version = match.group(1) if match else "unknown"
        result = (candidate, version)
        break
    _version_cache[ENGINE_PD_HTTPX] = result
    return result


def async_backend():
    """The embedded backend: aiohttp when installed, otherwise the pinned client."""
    if importlib.util.find_spec("aiohttp") is not None:
        try:
            import aiohttp
            return "aiohttp", getattr(aiohttp, "__version__", "unknown")
        except Exception:
            return "aiohttp", "unknown"
    return "pinned", "project transport"


def reset_cache():
    """Forget cached detection.  Tests and an in-place upgrade need this."""
    _version_cache.clear()
    global _capability_cache
    _capability_cache = None


def get_engine_capabilities():
    """Engine availability, versions and the selection order for each task."""
    global _capability_cache
    if _capability_cache is not None:
        return _capability_cache
    pd_path, pd_version = pd_httpx_info()
    backend, backend_version = async_backend()
    engines = {
        ENGINE_CURL: {
            "available": bool(curl_path()),
            "path": curl_path(),
            "version": curl_version(),
            "priority": 1,
            "roles": ["detailed request", "header and body inspection",
                      "redirect chain", "resource retrieval", "tls diagnostics"],
        },
        ENGINE_PD_HTTPX: {
            "available": bool(pd_path),
            "path": pd_path,
            "version": pd_version,
            "priority": 2,
            "roles": ["batch availability", "title and status", "ip and cname",
                      "tls metadata", "technology and cdn fingerprints"],
        },
        ENGINE_ASYNC: {
            "available": True,
            "path": None,
            "version": backend_version,
            "backend": backend,
            "priority": 3,
            "roles": ["embedded asynchronous fallback", "custom parsing"],
        },
    }
    selection = {}
    for task, order in TASK_ORDER.items():
        selection[task] = [name for name in order if engines[name]["available"]]
    capabilities = {
        "engines": engines,
        "selection": selection,
        "profiles": PROFILE_FOR_TASK,
        "checked_at": now_iso(),
    }
    _capability_cache = capabilities
    return capabilities


def select_engines(task):
    """Ordered, available engine names for a task (empty for an unknown task)."""
    return list(get_engine_capabilities()["selection"].get(str(task), ()))


def engine_version(name):
    return get_engine_capabilities()["engines"].get(name, {}).get("version")
