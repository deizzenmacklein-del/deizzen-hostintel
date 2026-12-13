"""Priority-2 HTTP engine: ProjectDiscovery httpx.

This is the Go batch prober, not the Python package named ``httpx``.  The
binary is accepted only from its dedicated path or an explicit override, and
its ``-version`` output must identify ProjectDiscovery.

The tool never receives a URL or a port: it is given a file of hostnames that
passed :mod:`intelligence.http_engines.scope`.  Its JSONL output is mapped into
the shared evidence shape, and every reported address and final destination is
checked again before the record is accepted.  It never decides the discovery
classification on its own.
"""
from __future__ import annotations

import json
import os
import tempfile

from security.ssrf import is_private_ip
from intelligence.http_engines import capabilities, process, scope
from intelligence.http_engines.evidence import (
    ENGINE_PD_HTTPX, PROFILE_BATCH, ProbeResult, body_title, sanitize_url,
)

MAX_BATCH_TARGETS = 200
BATCH_RATE_LIMIT = 40
BATCH_THREADS = 20

# Flags that must be present for the adapter to work at all.
REQUIRED_FLAGS = ("-l", "-json", "-silent", "-timeout")
# Optional flags are only passed when this version advertises them.
OPTIONAL_FLAGS = (
    ("-nc", ()),
    ("-duc", ()),
    ("-no-interactsh", ()),
    ("-retries", ("1",)),
    ("-max-redirs", ("3",)),
    ("-follow-redirects", ()),
    ("-title", ()),
    ("-server", ()),
    ("-td", ()),
    ("-cdn", ()),
    ("-ip", ()),
    ("-cname", ()),
    ("-tls-grab", ()),
    ("-content-type", ()),
)


def _parse_help(text):
    """The flags this installed version advertises."""
    text = str(text or "")
    known = {flag for flag, _values in OPTIONAL_FLAGS}
    known |= {"-l", "-json", "-silent", "-timeout", "-rl", "-threads"}
    return {flag for flag in known if flag in text}


class PDHttpxEngine:
    """Batch HTTP probing through the ProjectDiscovery binary."""

    name = ENGINE_PD_HTTPX

    def __init__(self, path=None, version=None):
        detected_path, detected_version = capabilities.pd_httpx_info()
        self.path = path or detected_path
        self.version = version or detected_version
        self._flags = None

    @property
    def available(self):
        return bool(self.path)

    async def supported_flags(self):
        if self._flags is not None:
            return self._flags
        if not self.available:
            self._flags = set()
            return self._flags
        stdout, stderr, _code, _timed_out = await process.run_process(
            [self.path, "-h"], timeout=15,
        )
        self._flags = _parse_help((stdout + stderr).decode("utf-8", "replace"))
        return self._flags

    def command_args(self, listing, flags, *, timeout=10, follow_redirects=True,
                     rate_limit=BATCH_RATE_LIMIT, threads=BATCH_THREADS):
        """The exact argv for one batch, filtered by the installed version."""
        args = [self.path, "-l", listing, "-json", "-silent",
                "-timeout", str(int(timeout))]
        for flag, values in OPTIONAL_FLAGS:
            if flag == "-follow-redirects" and not follow_redirects:
                continue
            if flag in ("-max-redirs",) and not follow_redirects:
                continue
            if flag in flags:
                args += [flag] + list(values)
        if "-rl" in flags:
            args += ["-rl", str(int(rate_limit))]
        if "-threads" in flags:
            args += ["-threads", str(int(threads))]
        return args

    async def probe_batch(self, targets, *, timeout=10, follow_redirects=True,
                          rate_limit=BATCH_RATE_LIMIT, threads=BATCH_THREADS,
                          cancel_check=None):
        """Probe hostnames.  Returns ``(results, rejected, meta)``."""
        allowed, rejected, validated = await scope.authorize_batch(
            targets, limit=MAX_BATCH_TARGETS,
        )
        meta = {
            "engine": self.name,
            "engine_version": self.version,
            "requested": len(targets or []),
            "authorised": len(allowed),
            "rejected": len(rejected),
        }
        if not self.available:
            meta["error"] = "ProjectDiscovery httpx is not installed"
            return [], rejected, meta
        if not allowed:
            return [], rejected, meta
        flags = await self.supported_flags()
        missing = [flag for flag in REQUIRED_FLAGS if flag not in flags]
        if missing:
            meta["error"] = "installed httpx does not support %s" % ", ".join(missing)
            return [], rejected, meta
        directory = tempfile.mkdtemp(prefix="deizzen-pdhttpx-")
        listing = os.path.join(directory, "targets.txt")
        try:
            with open(listing, "w", encoding="utf-8") as handle:
                # A trailing newline keeps every consumer, including a
                # line-oriented reader, from skipping the last hostname.
                handle.write("\n".join(allowed) + "\n")
            args = self.command_args(
                listing, flags, timeout=timeout,
                follow_redirects=follow_redirects, rate_limit=rate_limit,
                threads=threads,
            )
            if cancel_check is not None and cancel_check():
                raise RuntimeError("cancelled before batch probe")
            overall = max(30, min(240, 20 + len(allowed) * 2))
            stdout, stderr, _code, timed_out = await process.run_process(
                args, timeout=overall,
            )
            text = stdout.decode("utf-8", "replace")
            if timed_out:
                meta["error"] = "batch probe timed out"
                return [], rejected, meta
            if not text.strip() and stderr:
                last = stderr.decode("utf-8", "replace").strip().splitlines()[-1:]
                meta["error"] = (last[0] if last else "batch probe failed")[:200]
                return [], rejected, meta
            results, skipped = _map_output(text, allowed, validated)
            for item in results:
                item.engine_version = self.version
            rejected.extend(skipped)
            meta["rejected"] = len(rejected)
            meta["records"] = len(results)
            return results, rejected, meta
        finally:
            process.cleanup(directory)

    async def probe_single(self, host, **kwargs):
        """One hostname through the batch engine, or ``None`` when unavailable."""
        results, _rejected, _meta = await self.probe_batch([host], **kwargs)
        return results[0] if results else None


def _map_output(text, allowed_hosts, validated):
    """Map JSONL records to evidence, rejecting out-of-scope answers."""
    allowed = set(allowed_hosts)
    results, skipped = [], []
    seen = set()
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        host = scope.normalise_target(entry.get("input") or entry.get("host") or "")
        if not host:
            continue
        if host not in allowed:
            skipped.append({"host": host, "allowed": False, "reason": "out_of_scope"})
            continue
        if host in seen:
            continue
        result = _record_from_entry(entry, host)
        blocked = [ip for ip in (result.extra or {}).get("addresses") or []
                   if is_private_ip(ip)]
        if blocked:
            # The prober resolved a blocked address: the answer is not usable.
            skipped.append({"host": host, "allowed": False,
                            "reason": "blocked_ip"})
            continue
        expected = set(validated.get(host) or ())
        observed = set((result.extra or {}).get("addresses") or ())
        if expected and observed and not observed.issubset(expected):
            result.extra["address_changed"] = sorted(observed)
        seen.add(host)
        results.append(result)
    return results, skipped


def _record_from_entry(entry, host):
    url = entry.get("url") or entry.get("final_url") or ""
    status = entry.get("status_code")
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None
    failed = bool(entry.get("failed"))
    reason = None
    if failed:
        status = None
        reason = str(entry.get("error") or entry.get("failure") or "probe_failed")[:160]
    addresses = [str(item) for item in (entry.get("a") or []) if item]
    if not addresses and entry.get("host"):
        addresses = [str(entry["host"])]
    final_url = entry.get("final_url") or url
    final_host = scope.normalise_target(final_url)
    tls = entry.get("tls") if isinstance(entry.get("tls"), dict) else {}
    timings = {}
    try:
        timings["total_ms"] = round(float(entry.get("time") or 0) * 1000, 1)
    except (TypeError, ValueError):
        pass
    result = ProbeResult(
        ENGINE_PD_HTTPX, host, url or ("https://" + host), profile=PROFILE_BATCH,
        status=status,
        reason=reason,
        final_url=final_url or url,
        headers={"server": entry.get("webserver")} if entry.get("webserver") else {},
        content_type=entry.get("content_type"),
        body_bytes=_int_or_none(entry.get("content_length")),
        title=entry.get("title") or body_title(entry.get("body")),
        ip=addresses[0] if addresses else None,
        timings=timings,
        tls={
            "version": tls.get("tls_version"),
            "cipher": tls.get("cipher"),
            "subject": tls.get("subject_cn"),
            "issuer": tls.get("issuer_cn"),
            "not_before": tls.get("not_before"),
            "not_after": tls.get("not_after"),
            "san": list(tls.get("subject_an") or []),
            "fingerprint": tls.get("fingerprint_hash"),
        } if tls else {},
    )
    result.tls = {key: value for key, value in result.tls.items() if value}
    technologies = [str(item) for item in (entry.get("tech") or []) if item]
    if technologies:
        result.extra["technologies"] = technologies[:12]
    if entry.get("cdn_name"):
        result.extra["cdn"] = entry.get("cdn_name")
    if entry.get("cname"):
        result.extra["cname"] = [str(item) for item in entry["cname"]][:8]
    if addresses:
        result.extra["addresses"] = addresses[:6]
    if final_host and final_host != host:
        result.extra["redirected_to"] = sanitize_url(final_url)
        result.extra["destination_host"] = final_host
        # A destination response is never attributed to the requested host.
        result.extra["attributed_to_target"] = False
    return result


def _int_or_none(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
