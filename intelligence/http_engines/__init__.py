"""Multi-engine HTTP investigation.

curl is the first-priority detailed engine, ProjectDiscovery httpx the
second-priority batch engine and the embedded asynchronous client the fallback.
Every engine shares one scope gate and one evidence shape, so a report can say
which engine measured what and where two engines disagree.
"""
from intelligence.http_engines.capabilities import (
    get_engine_capabilities, reset_cache, select_engines,
)
from intelligence.http_engines.evidence import (
    ENGINE_ASYNC, ENGINE_CURL, ENGINE_PD_HTTPX, PROFILE_BATCH, PROFILE_DETAIL,
    PROFILE_EMBEDDED, ProbeResult, compare, engine_summary, sanitize_url,
    unavailable,
)
from intelligence.http_engines.manager import (
    HTTPEngineManager, engine_manager, reset_engine_manager, url_for,
)
from intelligence.http_engines.recipes import (
    BY_CATEGORY, CATEGORY_TITLES, RECIPES, catalogue, describe, recipe_ids,
    run_recipe,
)

__all__ = [
    "ENGINE_ASYNC", "ENGINE_CURL", "ENGINE_PD_HTTPX",
    "PROFILE_BATCH", "PROFILE_DETAIL", "PROFILE_EMBEDDED",
    "HTTPEngineManager", "ProbeResult", "BY_CATEGORY", "CATEGORY_TITLES",
    "RECIPES", "catalogue", "compare", "describe", "engine_manager",
    "engine_summary", "get_engine_capabilities", "recipe_ids",
    "reset_cache", "reset_engine_manager", "run_recipe", "sanitize_url",
    "select_engines", "unavailable", "url_for",
]
