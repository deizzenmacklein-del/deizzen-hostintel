"""Multi-engine HTTP investigation.

curl is the first-priority detailed engine, ProjectDiscovery httpx the
second-priority batch engine, HTTPie the API/session engine, GNU Wget2 the
resource engine, a Rust reqwest worker the alternative asynchronous engine,
and oha the administrator-only performance measurement tool.  The embedded
aiohttp client remains the application fallback.  Every engine shares one
scope gate and one evidence shape, so a report can say which engine measured
what and where two engines disagree.
"""
from intelligence.http_engines.capabilities import (
    get_engine_capabilities, reset_cache, select_engines,
)
from intelligence.http_engines.evidence import (
    ENGINE_ASYNC, ENGINE_CURL, ENGINE_HTTPIE, ENGINE_OHA, ENGINE_PD_HTTPX,
    ENGINE_REQWEST, ENGINE_WGET2, PROFILE_API, PROFILE_BATCH, PROFILE_DETAIL,
    PROFILE_EMBEDDED, PROFILE_PERFORMANCE, PROFILE_RESOURCE, ProbeResult,
    compare, engine_summary, sanitize_url, unavailable,
)
from intelligence.http_engines.manager import (
    HTTPEngineManager, engine_manager, reset_engine_manager, url_for,
)
from intelligence.http_engines.recipes import (
    BY_CATEGORY, CATEGORY_TITLES, RECIPES, catalogue, describe, recipe_ids,
    run_recipe,
)

__all__ = [
    "ENGINE_ASYNC", "ENGINE_CURL", "ENGINE_HTTPIE", "ENGINE_OHA",
    "ENGINE_PD_HTTPX", "ENGINE_REQWEST", "ENGINE_WGET2",
    "PROFILE_API", "PROFILE_BATCH", "PROFILE_DETAIL", "PROFILE_EMBEDDED",
    "PROFILE_PERFORMANCE", "PROFILE_RESOURCE",
    "HTTPEngineManager", "ProbeResult", "BY_CATEGORY", "CATEGORY_TITLES",
    "RECIPES", "catalogue", "compare", "describe", "engine_manager",
    "engine_summary", "get_engine_capabilities", "recipe_ids",
    "reset_cache", "reset_engine_manager", "run_recipe", "sanitize_url",
    "select_engines", "unavailable", "url_for",
]
