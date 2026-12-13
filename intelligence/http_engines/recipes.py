"""The curl investigation recipe library.

Each recipe is a named, reusable operation over the engine primitives.  The
shell commands in the project specification are the reference behaviour, not
something this module executes: no recipe builds a shell string, and no recipe
takes a raw user value into a command line.  Hostnames and paths are validated
by the scope gate before curl is started.

Recipes that cannot run honestly report why:

* ``proxy`` needs an explicitly configured proxy; none is configured.
* a resource that returns 404 is a real 404, not a discovery failure.
* a TLS fact that was not measured stays empty.
"""
from __future__ import annotations

import time
from urllib.parse import urlsplit

from intelligence.http_engines import capabilities, scope
from intelligence.http_engines.evidence import (
    ENGINE_CURL, PROFILE_DETAIL, body_digest, safe_headers, sanitize_url,
    sanitize_text,
)
from intelligence.http_engines.process import run_process

CATEGORY_TITLES = {
    "A": "Basic HTTP and host availability",
    "B": "Redirect and destination intelligence",
    "C": "Hotspot, ISP and resource investigation",
    "D": "Response and content intelligence",
    "E": "TLS, SNI and certificate intelligence",
    "F": "DNS and address correlation",
    "G": "Performance, retries and batch investigation",
}

# id, category, title, operation, options
_SPEC = (
    (1, "A", "Basic HTTPS response", "request", {"scheme": "https", "sample": 0}),
    (2, "A", "Basic HTTP response", "request", {"scheme": "http", "sample": 0}),
    (3, "A", "HTTPS with HTTP fallback", "both_schemes", {"follow": True}),
    (4, "A", "HTTP and HTTPS separately", "both_schemes", {}),
    (5, "A", "Inspect response headers", "request", {"method": "HEAD"}),
    (6, "A", "GET headers without body", "request", {"sample": 0}),
    (7, "A", "Complete response metrics", "request", {"metrics": True}),
    (8, "A", "Content type and size", "request", {"sample": 0}),
    (9, "A", "Negotiated response protocol", "request", {"metrics": True}),
    (10, "A", "Bounded response preview", "request", {"sample": 8192}),
    (11, "B", "Follow redirects", "request", {"follow": True, "max_redirects": 10}),
    (12, "B", "Do not follow redirects", "request", {}),
    (13, "B", "Redirect destination only", "request", {"follow": True, "redirect_only": True}),
    (14, "B", "Record final redirect destination", "request", {"follow": True, "sample": 0}),
    (15, "B", "Compare redirects over HTTP and HTTPS", "both_schemes",
     {"follow": True, "redirect_only": True}),
    (16, "B", "Headers for every redirect hop", "request",
     {"follow": True, "max_redirects": 10, "hops": True}),
    (17, "B", "Redirect handling with a strict limit", "request",
     {"follow": True, "max_redirects": 3}),
    (18, "B", "Redirect behaviour for /prices.json", "resource",
     {"path": "/prices.json", "follow": True, "max_redirects": 8}),
    (19, "C", "Inspect /prices.json", "resource", {"path": "/prices.json", "accept": "application/json"}),
    (20, "C", "prices.json headers and body", "resource", {"path": "/prices.json", "sample": 16384}),
    (21, "C", "Check /robots.txt", "resource", {"path": "/robots.txt"}),
    (22, "C", "Check /sitemap.xml", "resource", {"path": "/sitemap.xml"}),
    (23, "C", "Check /sitemap_index.xml", "resource", {"path": "/sitemap_index.xml"}),
    (24, "C", "Check /manifest.json", "resource", {"path": "/manifest.json"}),
    (25, "C", "Check /site.webmanifest", "resource", {"path": "/site.webmanifest"}),
    (26, "C", "Check /.well-known/security.txt", "resource", {"path": "/.well-known/security.txt"}),
    (27, "C", "Check OpenID configuration", "resource",
     {"path": "/.well-known/openid-configuration", "accept": "application/json"}),
    (28, "C", "Check a public API response", "resource",
     {"path": "/api/", "accept": "application/json"}),
    (29, "C", "Inspect the public homepage source", "request", {"sample": 32768}),
    (30, "C", "Extract HTTPS URL references", "extract", {"mode": "urls"}),
    (31, "D", "Inspect the HTML title", "extract", {"mode": "title"}),
    (32, "D", "Extract the canonical URL", "extract", {"mode": "canonical"}),
    (33, "D", "Extract resource references", "extract", {"mode": "references"}),
    (34, "D", "Extract JavaScript references", "extract", {"mode": "scripts"}),
    (35, "D", "Extract iframe references", "extract", {"mode": "iframes"}),
    (36, "D", "Extract API-looking paths", "extract", {"mode": "api"}),
    (37, "D", "Extract domain-like references", "extract", {"mode": "hosts"}),
    (38, "D", "Response body SHA-256", "extract", {"mode": "sha256"}),
    (39, "D", "Bounded response body for offline parsing", "extract", {"mode": "body"}),
    (40, "D", "Response header evidence", "request", {"sample": 0}),
    (41, "E", "Certificate subject and issuer", "tls", {"sub": "cert"}),
    (42, "E", "Certificate verification result", "tls", {"sub": "verify"}),
    (43, "E", "Negotiated TLS version", "tls", {"sub": "version"}),
    (44, "E", "Certificate chain evidence", "tls", {"sub": "chain"}),
    (45, "E", "Certificate dates", "tls", {"sub": "dates"}),
    (46, "E", "Certificate SAN values", "tls", {"sub": "san"}),
    (47, "E", "Negotiated HTTP/2 support", "request", {"http_version": "2", "sample": 0}),
    (48, "E", "Compare HTTP/1.1 and HTTP/2", "http_versions", {}),
    (49, "F", "IPv4 resolution", "dns", {"sub": "v4"}),
    (50, "F", "IPv6 resolution", "dns", {"sub": "v6"}),
    (51, "F", "Compare IPv4 and IPv6", "dns", {"sub": "compare"}),
    (52, "F", "Pinned request to a validated address", "dns", {"sub": "pinned"}),
    (53, "F", "DNS over HTTPS A record", "dns", {"sub": "doh", "type": "A"}),
    (54, "F", "Compare responses per validated address", "pin_compare", {}),
    (55, "F", "Response through an authorized proxy", "proxy", {}),
    (56, "G", "Bounded retry", "retry", {"attempts": 2, "delay": 1}),
    (57, "G", "Limited download rate", "request", {"limit_rate": 512000}),
    (58, "G", "Limited downloaded response size", "request", {"max_filesize": 1048576}),
    (59, "G", "Probe a list of authorized URLs in parallel", "bulk", {}),
    (60, "G", "Repeated controlled timing trials", "repeat", {"runs": 5}),
    (61, "G", "Range request", "request", {"byte_range": "0-4095", "sample": 0}),
    (62, "G", "Compression negotiation", "request", {"compressed": True, "sample": 0}),
    (63, "G", "Identity encoding", "request",
     {"extra_headers": {"Accept-Encoding": "identity"}, "sample": 0}),
    (64, "G", "HEAD response", "request", {"method": "HEAD"}),
    (65, "G", "Compare HEAD and GET", "compare_methods", {}),
    (66, "G", "OPTIONS response", "request", {"method": "OPTIONS", "sample": 0}),
    (67, "G", "Explicit Accept header", "request",
     {"accept": "text/html,application/json;q=0.9,*/*;q=0.8", "sample": 0}),
    (68, "G", "Browser-like user agent", "request", {"sample": 0}),
    (69, "G", "Connection reuse in one curl process", "sequence", {}),
    (70, "G", "Verbose diagnostic evidence", "diagnostics", {}),
)

RECIPES = tuple({
    "id": item[0],
    "category": item[1],
    "title": item[2],
    "op": item[3],
    "options": dict(item[4]),
} for item in _SPEC)

BY_ID = {item["id"]: item for item in RECIPES}
BY_CATEGORY = {
    key: [item for item in RECIPES if item["category"] == key]
    for key in CATEGORY_TITLES
}

SAFE_REQUEST_HEADERS = {"accept", "accept-encoding", "range", "user-agent"}


def recipe_ids():
    return [item["id"] for item in RECIPES]


def describe(recipe_id):
    item = BY_ID.get(int(recipe_id)) if str(recipe_id).strip().isdigit() else None
    if item is None:
        return None
    return {
        "id": item["id"],
        "category": item["category"],
        "category_title": CATEGORY_TITLES[item["category"]],
        "title": item["title"],
        "operation": item["op"],
    }


def catalogue():
    return [
        {**describe(item["id"]), "options": dict(item["options"])}
        for item in RECIPES
    ]


async def run_recipe(manager, target, recipe_id, *, extra_targets=None,
                     cancel_check=None, timeout=None, scheme="https"):
    """Run one recipe and return its real evidence, or an honest refusal."""
    item = BY_ID.get(int(recipe_id)) if str(recipe_id).strip().isdigit() else None
    if item is None:
        return {"ok": False, "error": "unknown recipe", "recipe": recipe_id}
    parts = scope.target_parts(target)
    host = parts["host"]
    port = parts["port"]
    if not host:
        return {"ok": False, "error": "a hostname or URL is required",
                "recipe": item["id"]}
    started = time.perf_counter()
    result = {
        "recipe": item["id"],
        "category": item["category"],
        "category_title": CATEGORY_TITLES[item["category"]],
        "title": item["title"],
        "target": host,
        "engine": ENGINE_CURL,
        "engine_version": manager.curl.version,
        "ok": True,
        "data": {},
        "error": None,
    }
    try:
        data, error = await _dispatch(
            manager, host, item, extra_targets=extra_targets,
            cancel_check=cancel_check, timeout=timeout, scheme=scheme,
            port=port,
        )
        result["data"] = data
        result["error"] = error
        result["ok"] = error is None
    except Exception as exc:  # a recipe never takes the caller down
        result["ok"] = False
        result["error"] = sanitize_text(str(exc))[:200]
    result["duration_ms"] = int((time.perf_counter() - started) * 1000)
    return result


async def _dispatch(manager, host, item, *, extra_targets, cancel_check, timeout,
                    scheme="https", port=None):
    options = item["options"]
    op = item["op"]
    timeout = timeout or 15
    if op == "request":
        evidence = await manager.curl.probe(
            _url(host, options.get("scheme", scheme), port),
            timeout=timeout, follow_redirects=options.get("follow", False),
            max_redirects=options.get("max_redirects", 5),
            method=options.get("method", "GET"),
            compressed=options.get("compressed", False),
            http_version=options.get("http_version"),
            sample_bytes=options.get("sample", 4096),
            accept=options.get("accept"),
            extra_headers=options.get("extra_headers"),
            byte_range=options.get("byte_range"),
            limit_rate=options.get("limit_rate"),
            max_filesize=options.get("max_filesize"),
            cancel_check=cancel_check,
        )
        return _request_data(evidence, options), (
            None if evidence.reachable else evidence.reason or "no response"
        )
    if op == "resource":
        evidence = await manager.curl.probe(
            _url(host, scheme, port) + str(options.get("path") or "/"),
            timeout=timeout, follow_redirects=options.get("follow", True),
            max_redirects=options.get("max_redirects", 5),
            sample_bytes=options.get("sample", 4096),
            accept=options.get("accept"),
            cancel_check=cancel_check,
        )
        return _request_data(evidence, options), None
    if op == "extract":
        return await _extract(manager, host, options, timeout, scheme, port)
    if op == "tls":
        facts = await manager.curl.tls_inspect(host, timeout=timeout)
        return _tls_data(facts, options.get("sub")), (
            facts.get("error") if facts.get("status") == "UNABLE TO VERIFY" else None
        )
    if op == "http_versions":
        return await _compare(manager, host, timeout, port, lambda version: dict(
            http_version=version,
        ))
    if op == "compare_methods":
        head = await manager.curl.probe(
            _url(host, port=port), method="HEAD", timeout=timeout, sample_bytes=0,
            cancel_check=cancel_check,
        )
        get = await manager.curl.probe(
            _url(host, port=port), timeout=timeout, sample_bytes=0,
            cancel_check=cancel_check,
        )
        return {
            "HEAD": _request_data(head, {}),
            "GET": _request_data(get, {}),
            "same_status": head.status == get.status,
        }, None
    if op == "both_schemes":
        http_result = await manager.curl.probe(
            _url(host, "http", port), timeout=timeout,
            follow_redirects=options.get("follow", False),
            max_redirects=options.get("max_redirects", 5),
            sample_bytes=0, cancel_check=cancel_check,
        )
        https_result = await manager.curl.probe(
            _url(host, "https", port), timeout=timeout,
            follow_redirects=options.get("follow", False),
            max_redirects=options.get("max_redirects", 5),
            sample_bytes=0, cancel_check=cancel_check,
        )
        return {
            "HTTP": _request_data(http_result, options),
            "HTTPS": _request_data(https_result, options),
        }, None
    if op == "pin_compare":
        ok, ips, error = await scope.resolve_checked(host)
        if not ok:
            return {}, error
        rows = []
        for ip in ips[:4]:
            evidence = await manager.curl.probe(
                _url(host, port=port), timeout=timeout, sample_bytes=0,
                ip_override=ip,
                cancel_check=cancel_check,
            )
            rows.append({
                "address": ip,
                "status": evidence.status,
                "reason": evidence.reason,
                "final_url": sanitize_url(evidence.final_url),
            })
        return {"addresses": rows}, None
    if op == "dns":
        return await _dns(manager, host, options, timeout, port)
    if op == "retry":
        attempts = []
        for attempt in range(int(options.get("attempts", 2)) + 1):
            evidence = await manager.curl.probe(
                _url(host, port=port), timeout=timeout, sample_bytes=0,
                cancel_check=cancel_check,
            )
            attempts.append({
                "attempt": attempt + 1,
                "status": evidence.status,
                "reason": evidence.reason,
                "total_ms": evidence.timings.get("total_ms"),
            })
            if evidence.reachable:
                break
            if attempt < int(options.get("attempts", 2)):
                await _sleep(float(options.get("delay", 1)))
        return {"attempts": attempts, "responded": any(
            row["status"] is not None for row in attempts
        )}, None
    if op == "repeat":
        runs = []
        for index in range(int(options.get("runs", 5))):
            evidence = await manager.curl.probe(
                _url(host, port=port), timeout=timeout, sample_bytes=0,
                cancel_check=cancel_check,
            )
            runs.append({
                "run": index + 1,
                "status": evidence.status,
                **{key: value for key, value in evidence.timings.items()
                   if key.endswith("_ms")},
            })
        return {"runs": runs}, None
    if op == "sequence":
        return await _sequence(manager, host, timeout, port)
    if op == "diagnostics":
        return await _diagnostics(manager, host, timeout, port)
    if op == "bulk":
        targets = [host] + [
            item for item in (extra_targets or [])
            if scope.normalise_target(item) and scope.normalise_target(item) != host
        ]
        batch = await manager.probe_batch(targets, timeout=timeout)
        return {
            "engine": batch["meta"].get("engine"),
            "engine_version": batch["meta"].get("engine_version"),
            "records": [
                {"target": item.target, "status": item.status,
                 "reason": item.reason, "final_url": sanitize_url(item.final_url)}
                for item in batch["results"]
            ],
            "rejected": batch["rejected"],
        }, None
    if op == "proxy":
        # A proxy resolves the target itself, which would bypass the pinned
        # scope check this engine depends on.  The recipe reports that honestly
        # instead of presenting a direct request as a proxied one.
        return {}, "proxy_testing_not_supported"
    return {}, "recipe operation is not implemented"


def _url(host, scheme="https", port=None):
    if port:
        return "%s://%s:%d" % (scheme, host, int(port))
    return "%s://%s" % (scheme, host)


def _request_data(evidence, options):
    data = {
        "url": sanitize_url(evidence.url),
        "status": evidence.status,
        "reason": evidence.reason,
        "final_url": sanitize_url(evidence.final_url),
        "ip": evidence.ip,
        "http_version": evidence.http_version,
        "content_type": evidence.content_type,
        "bytes": evidence.body_bytes,
        "timings": dict(evidence.timings),
        "headers": safe_headers(evidence.headers),
        "redirects": len(evidence.redirects or []),
    }
    if options.get("hops"):
        data["hop_evidence"] = [
            {"url": sanitize_url(hop.get("url")), "status": hop.get("status")}
            for hop in evidence.redirects or []
        ]
    if options.get("redirect_only"):
        data["chain"] = [
            {"status": hop.get("status"), "destination": sanitize_url(hop.get("location"))}
            for hop in evidence.redirects or []
        ] + [{"status": evidence.status, "destination": sanitize_url(evidence.final_url)}]
        data.pop("headers", None)
    if options.get("sample"):
        data["title"] = evidence.title
        data["body_sha256"] = evidence.body_sha256
        data["sample_bytes"] = len(evidence.body_sample or b"")
    return data


def _tls_data(facts, sub):
    if sub == "cert":
        return {"subject": facts.get("subject"), "issuer": facts.get("issuer"),
                "status": facts.get("status")}
    if sub == "verify":
        return {"verification": facts.get("verification"),
                "status": facts.get("status"), "error": facts.get("error")}
    if sub == "version":
        return {"tls_version": facts.get("tls_version"), "cipher": facts.get("cipher")}
    if sub == "dates":
        return {"not_before": facts.get("not_before"), "not_after": facts.get("not_after")}
    if sub == "san":
        return {"san": list(facts.get("san") or [])}
    return {
        "status": facts.get("status"),
        "verification": facts.get("verification"),
        "chain_note": "certificate chain is collected by the Host Scanner TLS section",
    }


async def _compare(manager, host, timeout, port, kwargs_for):
    first = await manager.curl.probe(_url(host, port=port), timeout=timeout,
                                     sample_bytes=0, **kwargs_for("1.1"))
    second = await manager.curl.probe(_url(host, port=port), timeout=timeout,
                                      sample_bytes=0, **kwargs_for("2"))
    rows = {"HTTP/1.1": first, "HTTP/2": second}
    return {
        "results": {
            name: {
                "status": evidence.status,
                "version": evidence.http_version,
                "total_ms": evidence.timings.get("total_ms"),
                "reason": evidence.reason,
            } for name, evidence in rows.items()
        },
        "same_status": first.status == second.status,
    }, None


async def _dns(manager, host, options, timeout, port=None):
    from security.ssrf import resolve_and_check_async
    sub = options.get("sub")
    if sub in ("v4", "v6", "compare"):
        ok, ips, error = await resolve_and_check_async(host)
        if not ok:
            return {}, error
        v4 = [ip for ip in ips if ":" not in ip]
        v6 = [ip for ip in ips if ":" in ip]
        if sub == "v4":
            return {"ipv4": v4}, None if v4 else "no IPv4 answer"
        if sub == "v6":
            return {"ipv6": v6}, None if v6 else "no IPv6 answer"
        return {"ipv4": v4, "ipv6": v6, "count": len(ips)}, None
    if sub == "pinned":
        evidence = await manager.curl.probe(_url(host, port=port), timeout=timeout,
                                            sample_bytes=0)
        return {
            "connected_address": evidence.ip,
            "status": evidence.status,
            "note": "curl connected to the validated address with the real hostname and SNI",
        }, None if evidence.reachable else evidence.reason
    if sub == "doh":
        record_type = str(options.get("type") or "A")[:8]
        url = "https://cloudflare-dns.com/dns-query?name=%s&type=%s" % (host, record_type)
        evidence = await manager.curl.probe(
            url, timeout=timeout, sample_bytes=16384, accept="application/dns-json",
        )
        if not evidence.reachable:
            return {}, evidence.reason or "DNS-over-HTTPS request failed"
        import json
        try:
            payload = json.loads((evidence.body_sample or b"").decode("utf-8", "replace"))
        except ValueError:
            return {}, "DNS-over-HTTPS response was not JSON"
        answers = [
            {"type": item.get("type"), "data": item.get("data"), "ttl": item.get("TTL")}
            for item in payload.get("Answer") or [] if isinstance(item, dict)
        ]
        return {
            "resolver": "cloudflare-dns.com",
            "status": payload.get("Status"),
            "answers": answers,
        }, None
    return {}, "unknown DNS operation"


async def _extract(manager, host, options, timeout, scheme="https", port=None):
    evidence = await manager.curl.probe(
        _url(host, scheme, port), timeout=timeout, sample_bytes=65536,
    )
    if not evidence.reachable:
        return {}, evidence.reason or "no response"
    body = (evidence.body_sample or b"").decode("utf-8", "replace")
    mode = options.get("mode")
    from discovery.response_intel.extractor import extract_references
    references = extract_references(
        body, base_url=evidence.final_url or _url(host, scheme, port),
        content_type=evidence.content_type,
        source_url=evidence.final_url or _url(host, scheme, port),
    )
    if mode == "title":
        return {"title": evidence.title}, None if evidence.title else "no title element"
    if mode == "canonical":
        import re
        match = re.search(
            r"<link[^>]+rel=[\"']?canonical[\"']?[^>]*>", body, re.I,
        )
        value = None
        if match:
            href = re.search(r"href=[\"']([^\"']+)", match.group(0), re.I)
            value = sanitize_url(href.group(1)) if href else None
        return {"canonical": value}, None if value else "no canonical link"
    if mode == "sha256":
        return {"sha256": body_digest(body), "bytes": len(body)}, None
    if mode == "body":
        return {"body": body[:8192], "bytes": len(body), "truncated": len(body) > 8192}, None
    if mode == "scripts":
        rows = [ref for ref in references if ref.get("location", "").startswith("script[")]
        return {"references": rows[:60], "count": len(rows)}, None
    if mode == "iframes":
        rows = [ref for ref in references if ref.get("location", "").startswith("iframe[")]
        return {"references": rows[:60], "count": len(rows)}, None
    if mode == "api":
        rows = []
        for ref in references:
            url = ref.get("url") or ""
            path = urlsplit(url).path if url else ""
            if "/api/" in path or "/graphql" in path:
                rows.append(ref)
        return {"references": rows[:60], "count": len(rows)}, None
    if mode == "hosts":
        hosts = sorted({ref.get("host") for ref in references if ref.get("host")})
        return {"hosts": hosts[:200], "count": len(hosts)}, None
    if mode == "urls":
        urls = sorted({ref.get("url") for ref in references if ref.get("url")})
        return {"urls": urls[:200], "count": len(urls)}, None
    return {"references": references[:200], "count": len(references)}, None


async def _sequence(manager, host, timeout, port=None):
    """One curl process with two operations, so reuse is actually measured."""
    ok, ips, error = await scope.resolve_checked(host)
    if not ok:
        return {}, error
    from urllib.parse import urlparse
    parsed = urlparse(_url(host, port=port))
    base = manager.curl._base_args(
        parsed, ips[0], timeout, min(8, timeout),
    )
    # Every operation repeats the connection options: ``--next`` resets
    # per-operation flags, and a missing ``--resolve`` would let curl resolve
    # the hostname itself instead of using the validated address.
    args = ["-q", "-sS"]
    for index in (1, 2):
        if index > 1:
            args.append("--next")
        args += list(base)
        args += ["-o", "/dev/null", "-w", "REUSE%d=%%{time_total}\\n" % index,
                 _url(host, port=port)]
    started = time.perf_counter()
    stdout, stderr, code, timed_out = await run_process(
        [manager.curl.path] + args, timeout=timeout * 2 + 5,
    )
    text = stdout.decode("utf-8", "replace")
    runs = {}
    for line in text.splitlines():
        if "=" in line and line.startswith("REUSE"):
            name, value = line.split("=", 1)
            runs[name] = value.strip()
    return {
        "processes": 1,
        "runs": runs,
        "exit_code": code,
        "wall_ms": int((time.perf_counter() - started) * 1000),
        "error": None if code == 0 else (stderr.decode("utf-8", "replace")[-160:] or "curl failed"),
    }, None if code == 0 else "curl sequence failed"


async def _diagnostics(manager, host, timeout, port=None):
    ok, ips, error = await scope.resolve_checked(host)
    if not ok:
        return {}, error
    from urllib.parse import urlparse
    parsed = urlparse(_url(host, port=port))
    args = manager.curl._base_args(parsed, ips[0], timeout, min(8, timeout))
    args += ["-v", "-o", "/dev/null", _url(host, port=port)]
    _stdout, stderr, _code, _timed = await run_process(
        [manager.curl.path] + args, timeout=timeout + 5,
    )
    lines = []
    for line in stderr.decode("utf-8", "replace").splitlines():
        lowered = line.lower()
        if any(word in lowered for word in (
            "cookie", "authorization", "set-cookie", "proxy-authorization",
            "token=", "password=",
        )):
            continue
        lines.append(sanitize_text(line)[:300])
        if len(lines) >= 60:
            break
    return {
        "diagnostic": "\n".join(lines),
        "redacted": True,
        "note": "cookies, authorization headers and credential query values are removed",
    }, None


async def _sleep(seconds):
    import asyncio
    try:
        await asyncio.sleep(max(0.0, float(seconds)))
    except asyncio.CancelledError:
        raise


def supported_engines():
    caps = capabilities.get_engine_capabilities()
    return {
        "recipes": len(RECIPES),
        "engine": ENGINE_CURL,
        "engine_available": caps["engines"][ENGINE_CURL]["available"],
        "engine_version": caps["engines"][ENGINE_CURL]["version"],
        "profile": PROFILE_DETAIL,
    }
