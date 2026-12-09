"""DNSSEC resource limits and cancellation are honest, not silent."""
import time

from intelligence.dns import dnssec as dn


def test_query_budget_stops_after_the_limit():
    budget = {"queries": 1, "max": 1, "timeout": 10, "started": time.time()}
    assert dn._budget_exhausted(budget) == "QUERY BUDGET EXCEEDED"


def test_time_budget_stops_a_slow_check():
    budget = {"queries": 0, "max": 10, "timeout": 1, "started": time.time() - 5}
    assert dn._budget_exhausted(budget) == "TIME BUDGET EXCEEDED"


def test_cancelled_check_returns_indeterminate_and_a_budget():
    result = dn.inspect_dnssec("example.com", cancel_check=lambda: True)
    assert result["status"] == dn.STATUS_INDETERMINATE
    assert "cancel" in result["reason"].lower()
    assert result["query_budget"]["max_queries"] >= 1


def test_cancelled_evidence_never_claims_validation():
    result = dn.classify_dnssec({
        "hostname": "example.com",
        "dnskey_count": 2,
        "ds_count": 1,
        "local_validation": "INCOMPLETE",
        "local_errors": ["DNSSEC check cancelled during chain walk"],
    })
    assert result["status"] == dn.STATUS_INDETERMINATE
    assert result["validation_source"] != "LOCAL CRYPTOGRAPHIC CHAIN"
