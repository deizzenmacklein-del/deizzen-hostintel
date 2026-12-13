"""Detect the available HTTP engines and their exact versions.

Priority 1 is curl (libcurl) for detailed investigation.  Priority 2 is
ProjectDiscovery httpx for batch probing.  HTTPie, GNU Wget2, the Rust reqwest
worker and oha are specialist engines, and the embedded asynchronous client is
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
import sys

from intelligence.http_engines.evidence import (
    ENGINE_ASYNC, ENGINE_CURL, ENGINE_HTTPIE, ENGINE_OHA, ENGINE_PD_HTTPX,
    ENGINE_REQWEST, ENGINE_WGET2, PROFILE_API, PROFILE_BATCH, PROFILE_DETAIL,
    PROFILE_EMBEDDED, PROFILE_PERFORMANCE, PROFILE_RESOURCE, now_iso,
)

PD_HTTPX_PATHS = (
    "/opt/deizzen-hostintel/bin/pd-httpx",
    "/usr/local/bin/pd-httpx",
)

BIN_DIR = "/opt/deizzen-hostintel/bin"

TASK_ORDER = {
    "single": (ENGINE_CURL, ENGINE_ASYNC),
    "resource": (ENGINE_WGET2, ENGINE_CURL),
    "api": (ENGINE_HTTPIE, ENGINE_CURL),
    "redirects": (ENGINE_CURL, ENGINE_ASYNC),
    "batch": (ENGINE_PD_HTTPX, ENGINE_REQWEST, ENGINE_CURL),
    "async": (ENGINE_REQWEST, ENGINE_ASYNC),
    "performance": (ENGINE_OHA,),
    "embedded": (ENGINE_ASYNC,),
}

PROFILE_FOR_TASK = {
    "single": PROFILE_DETAIL,
    "resource": PROFILE_RESOURCE,
    "api": PROFILE_API,
    "redirects": PROFILE_DETAIL,
    "batch": PROFILE_BATCH,
    "async": PROFILE_EMBEDDED,
    "performance": PROFILE_PERFORMANCE,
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


def _first_executable(candidates):
    for candidate in candidates:
        if not candidate:
            continue
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _detect(env_name, command_names, fixed_paths=()):
    """A binary path from an explicit override, then the approved path, then PATH."""
    override = os.getenv(env_name, "").strip()
    candidates = []
    if override:
        candidates.append(override)
    candidates.extend(fixed_paths)
    for name in command_names:
        candidates.append(shutil.which(name))
    return _first_executable(candidates)


def _version_line(output, pattern):
    match = re.search(pattern, str(output or ""), re.I)
    return match.group(1) if match else None


def curl_path():
    return _detect(
        "DEIZZEN_CURL_BIN", ("curl",),
        ("/usr/bin/curl", "/usr/local/bin/curl", "/bin/curl"),
    )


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


def httpie_path():
    return _detect(
        "DEIZZEN_HTTPIE_BIN", ("http",),
        (
            os.path.join(BIN_DIR, "http"),
            os.path.join(os.path.dirname(sys.executable), "http"),
            "/usr/local/bin/http",
        ),
    )


def httpie_version():
    if ENGINE_HTTPIE in _version_cache:
        return _version_cache[ENGINE_HTTPIE]
    path = httpie_path()
    version = None
    if path:
        output = _run((path, "--version"))
        version = _version_line(output, r"([0-9]+\.[0-9]+(?:\.[0-9]+)?)")
    _version_cache[ENGINE_HTTPIE] = version
    return version


def wget2_path():
    return _detect(
        "DEIZZEN_WGET2_BIN", ("wget2",),
        (os.path.join(BIN_DIR, "wget2"), "/usr/local/bin/wget2", "/usr/bin/wget2"),
    )


def wget2_version():
    if ENGINE_WGET2 in _version_cache:
        return _version_cache[ENGINE_WGET2]
    path = wget2_path()
    version = None
    if path:
        output = _run((path, "--version"))
        version = _version_line(output, r"GNU Wget2\s+([0-9][0-9A-Za-z.\-]*)")
    _version_cache[ENGINE_WGET2] = version
    return version


def reqwest_path():
    return _detect(
        "DEIZZEN_REQWEST_BIN", ("reqwest-worker",),
        (os.path.join(BIN_DIR, "reqwest-worker"), "/usr/local/bin/reqwest-worker"),
    )


def reqwest_version():
    if ENGINE_REQWEST in _version_cache:
        return _version_cache[ENGINE_REQWEST]
    path = reqwest_path()
    version = None
    if path:
        output = _run((path, "--version"))
        version = _version_line(output, r"([0-9]+\.[0-9]+\.[0-9]+)")
    _version_cache[ENGINE_REQWEST] = version
    return version


def oha_path():
    return _detect(
        "DEIZZEN_OHA_BIN", ("oha",),
        (os.path.join(BIN_DIR, "oha"), "/usr/local/bin/oha"),
    )


def oha_version():
    if ENGINE_OHA in _version_cache:
        return _version_cache[ENGINE_OHA]
    path = oha_path()
    version = None
    if path:
        output = _run((path, "--version"))
        version = _version_line(output, r"oha\s+([0-9][0-9A-Za-z.\-]*)")
    _version_cache[ENGINE_OHA] = version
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
        match = re.search(
            r"(?:httpx\s+version|current version|httpx)\s*:?\s*v?([0-9][0-9A-Za-z.\-]*)",
            output, re.I,
        )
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
            "role": "detailed investigation",
            "pinned": True,
            "roles": ["detailed request", "header and body inspection",
                      "redirect chain", "resource retrieval", "tls diagnostics"],
        },
        ENGINE_PD_HTTPX: {
            "available": bool(pd_path),
            "path": pd_path,
            "version": pd_version,
            "priority": 2,
            "role": "batch probing",
            "pinned": "addresses checked after the run",
            "roles": ["batch availability", "title and status", "ip and cname",
                      "tls metadata", "technology and cdn fingerprints"],
        },
        ENGINE_HTTPIE: {
            "available": bool(httpie_path()),
            "path": httpie_path(),
            "version": httpie_version(),
            "priority": 3,
            "role": "api and session diagnostics",
            "pinned": True,
            "pin_method": "loopback CONNECT proxy",
            "roles": ["json request", "api response", "session and cookie diagnostics"],
        },
        ENGINE_WGET2: {
            "available": bool(wget2_path()),
            "path": wget2_path(),
            "version": wget2_version(),
            "priority": 4,
            "role": "resource retrieval",
            "pinned": True,
            "pin_method": "loopback CONNECT proxy",
            "roles": ["bounded public resource retrieval", "sitemap and asset collection"],
        },
        ENGINE_REQWEST: {
            "available": bool(reqwest_path()),
            "path": reqwest_path(),
            "version": reqwest_version(),
            "priority": 5,
            "role": "asynchronous worker",
            "pinned": True,
            "roles": ["pooled asynchronous requests", "pinned connections"],
        },
        ENGINE_OHA: {
            "available": bool(oha_path()),
            "path": oha_path(),
            "version": oha_version(),
            "priority": 6,
            "role": "administrator performance measurement",
            "pinned": True,
            "pin_method": "loopback CONNECT proxy",
            "roles": ["benchmark requests per second", "latency percentiles"],
        },
        ENGINE_ASYNC: {
            "available": True,
            "path": None,
            "version": backend_version,
            "backend": backend,
            "priority": 7,
            "role": "embedded asynchronous fallback",
            "pinned": True,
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
