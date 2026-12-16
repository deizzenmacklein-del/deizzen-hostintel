#!/usr/bin/env python3
"""Read-only DNS/HTTP diagnostics for an authorized network vantage.

This script does not modify resolver, firewall, service, or application settings.
It prints proxy variable NAMES only and never prints their values.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse


def normalize_host(value: str) -> str:
    text = str(value or "").strip()
    if "://" in text:
        text = urllib.parse.urlsplit(text).hostname or ""
    text = text.split("/", 1)[0].strip().rstrip(".")
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if not text or len(text) > 253 or any(ch.isspace() for ch in text):
        raise ValueError("invalid hostname")
    if not re.fullmatch(r"[A-Za-z0-9._:-]+", text):
        raise ValueError("hostname contains unsupported characters")
    return text


def run(command, timeout=18):
    try:
        result = subprocess.run(command, capture_output=True, text=True,
                                timeout=timeout, check=False)
        return {"exit_code": result.returncode,
                "stdout": result.stdout[-6000:],
                "stderr": result.stderr[-2000:]}
    except FileNotFoundError:
        return {"unavailable": command[0] + " not installed"}
    except subprocess.TimeoutExpired:
        return {"timeout": True}


def dns_python(host):
    output = {"getaddrinfo": [], "getaddrinfo_error": None}
    try:
        output["getaddrinfo"] = sorted({item[4][0] for item in socket.getaddrinfo(
            host, None, type=socket.SOCK_STREAM)})
    except Exception as exc:
        output["getaddrinfo_error"] = f"{type(exc).__name__}: {exc}"
    try:
        import dns.resolver
    except ImportError:
        output["dnspython"] = "not installed"
        return output
    output["dnspython"] = {}
    for label, servers in (("system", None), ("google", ["8.8.8.8"]),
                           ("cloudflare", ["1.1.1.1"])):
        resolver = dns.resolver.Resolver(configure=True)
        resolver.timeout, resolver.lifetime = 3, 5
        if servers:
            resolver.nameservers = servers
        output["dnspython"][label] = {}
        for record in ("A", "AAAA", "CNAME"):
            try:
                answer = resolver.resolve(host, record)
                output["dnspython"][label][record] = [str(item) for item in answer]
            except Exception as exc:
                output["dnspython"][label][record] = {
                    "error": type(exc).__name__, "detail": str(exc)[:180]}
    return output


def curl_checks(host):
    if not shutil.which("curl"):
        return {"unavailable": "curl not installed"}
    checks = {}
    for scheme in ("https", "http"):
        for family, flag in (("ipv4", "-4"), ("ipv6", "-6")):
            key = f"{scheme}_{family}"
            checks[key] = run([
                "curl", "-q", "-sS", "-D", "-", "-o", os.devnull,
                flag, "--max-time", "15", "--connect-timeout", "6",
                "-w", "\\n[diagnostic] code=%{http_code} ip=%{remote_ip} "
                     "redirects=%{num_redirects} final=%{url_effective} "
                     "ssl=%{ssl_verify_result} error=%{errormsg}\\n",
                f"{scheme}://{host}/",
            ], timeout=20)
    checks["https_follow_redirects_ipv4"] = run([
        "curl", "-q", "-sS", "-L", "-D", "-", "-o", os.devnull,
        "-4", "--max-time", "20", "--connect-timeout", "6",
        "-w", "\\n[redirect diagnostic] code=%{http_code} ip=%{remote_ip} "
             "redirects=%{num_redirects} final=%{url_effective} "
             "ssl=%{ssl_verify_result} error=%{errormsg}\\n",
        f"https://{host}/",
    ], timeout=24)
    if shutil.which("openssl"):
        checks["tls_sni_certificate"] = run([
            "openssl", "s_client", "-connect", f"{host}:443",
            "-servername", host, "-brief",
        ], timeout=14)
    else:
        checks["tls_sni_certificate"] = {"unavailable": "openssl not installed"}
    return checks


def httpx_check(host):
    try:
        import httpx
    except ImportError:
        return "httpx not installed"
    result = {}
    for scheme in ("https", "http"):
        try:
            with httpx.Client(timeout=10, follow_redirects=True, trust_env=False) as client:
                response = client.get(f"{scheme}://{host}/")
            result[scheme] = {"status": response.status_code,
                              "final_url": str(response.url),
                              "server": response.headers.get("server")}
        except Exception as exc:
            result[scheme] = {"error": type(exc).__name__, "detail": str(exc)[:200]}
    return result


def resolver_config():
    """Return resolver directives only; omit comments and unrelated file data."""
    path = "/etc/resolv.conf"
    try:
        directives = []
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                fields = line.strip().split()
                if fields and fields[0] in ("nameserver", "search", "domain", "options"):
                    directives.append(" ".join(fields))
        return directives
    except OSError as exc:
        return [f"unavailable: {type(exc).__name__}"]


def inspect(host):
    host = normalize_host(host)
    return {
        "hostname": host,
        "note": "Read-only observations from this machine/network vantage; not proof of global host state.",
        "observed_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "runtime": {"os": platform.platform(),
                    "python": sys.version.split()[0],
                    "httpx_version": getattr(__import__("httpx"), "__version__", None) if importlib.util.find_spec("httpx") else None,
                    "dnspython_version": getattr(__import__("dns"), "__version__", None) if importlib.util.find_spec("dns") else None,
                    "curl_version": run(["curl", "--version"], timeout=5),
                    "resolver_config": resolver_config(),
                    "proxy_variable_names_only": sorted(
                        key for key in os.environ if "proxy" in key.lower())},
        "dns": dns_python(host),
        "curl": curl_checks(host),
        "httpx": httpx_check(host),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hosts", nargs="+", help="hostnames, e.g. knet.spot email.spot")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args()
    reports = []
    for value in args.hosts:
        try:
            reports.append(inspect(value))
        except ValueError as exc:
            reports.append({"input": value, "error": str(exc)})
    if args.json:
        print(json.dumps(reports, indent=2))
    else:
        for report in reports:
            print("=" * 72)
            print(json.dumps(report, indent=2))
    return 0 if all("error" not in item for item in reports) else 2


if __name__ == "__main__":
    raise SystemExit(main())
