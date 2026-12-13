#!/usr/bin/env python3
"""Inspect and benchmark the DEIZZEN HOSTINTEL HTTP engines.

Read-only helper.  It prints engine availability and versions, runs one curl
recipe against an authorized public target, or measures a real benchmark.  It
never prints a credential and never contacts an address the scope gate rejects.

Examples:
    python scripts/http_engines.py capabilities
    python scripts/http_engines.py recipes
    python scripts/http_engines.py recipe 7 example.com
    python scripts/http_engines.py benchmark example.com github.com --trials 2
    python scripts/http_engines.py probe example.com --redirects
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from intelligence.http_engines import catalogue, engine_manager, run_recipe  # noqa: E402
from intelligence.http_engines.benchmark import summarize  # noqa: E402


def _capabilities(_args):
    data = engine_manager().get_engine_capabilities()
    print(json.dumps(data, indent=2, sort_keys=True))
    return 0


def _recipes(args):
    rows = catalogue()
    if args.category:
        rows = [row for row in rows if row["category"] == args.category.upper()]
    for row in rows:
        print("%2d  [%s]  %-38s %s" % (
            row["id"], row["category"], row["title"], row["operation"],
        ))
    print("\n%d recipe(s)" % len(rows))
    return 0


async def _recipe(args):
    result = await run_recipe(
        engine_manager(), args.target, args.recipe_id,
    )
    print(json.dumps(result, indent=2, sort_keys=True, default=str))
    return 0 if result.get("ok") else 1


async def _benchmark(args):
    payload = await engine_manager().benchmark_engines(
        args.targets, trials=args.trials, concurrency=args.concurrency,
        timeout=args.timeout, profile=args.profile,
        persist=not args.no_history, measure_oha=True,
    )
    if not args.no_history:
        payload.pop("targets", None)
    print(json.dumps(payload, indent=2, sort_keys=True, default=str))
    print("\n" + summarize(payload), file=sys.stderr)
    return 0 if payload.get("ok") else 1


async def _probe(args):
    result = await engine_manager().probe_single(
        args.target, follow_redirects=args.redirects, cross_check=args.cross_check,
    )
    print(json.dumps(result.to_dict(), indent=2, sort_keys=True, default=str))
    return 0 if result.reachable else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    capabilities_parser = sub.add_parser("capabilities", help="show engines and versions")
    capabilities_parser.set_defaults(func=_capabilities)

    recipes_parser = sub.add_parser("recipes", help="list the curl recipe library")
    recipes_parser.add_argument("--category", default=None)
    recipes_parser.set_defaults(func=_recipes)

    recipe_parser = sub.add_parser("recipe", help="run one recipe against a target")
    recipe_parser.add_argument("recipe_id", type=int)
    recipe_parser.add_argument("target")
    recipe_parser.set_defaults(func=lambda args: asyncio.run(_recipe(args)))

    benchmark_parser = sub.add_parser("benchmark", help="measure the engines")
    benchmark_parser.add_argument("targets", nargs="+")
    benchmark_parser.add_argument("--trials", type=int, default=2)
    benchmark_parser.add_argument("--concurrency", type=int, default=5)
    benchmark_parser.add_argument("--timeout", type=int, default=10)
    benchmark_parser.add_argument("--profile", choices=("batch", "single"),
                                  default="batch")
    benchmark_parser.add_argument("--no-history", action="store_true")
    benchmark_parser.set_defaults(func=lambda args: asyncio.run(_benchmark(args)))

    probe_parser = sub.add_parser("probe", help="probe one target")
    probe_parser.add_argument("target")
    probe_parser.add_argument("--redirects", action="store_true")
    probe_parser.add_argument("--cross-check", action="store_true")
    probe_parser.set_defaults(func=lambda args: asyncio.run(_probe(args)))

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
