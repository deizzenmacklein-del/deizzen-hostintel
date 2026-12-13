"""DNSSEC classification, signature and chain tests.

Deterministic: parsing and classification are pure functions, and the crypto
checks build their own signed RRsets.  No network is used here.
"""
import time

import dns.dnssec
import dns.name
import dns.rdata
import dns.rrset
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from intelligence.dns import dnssec as dn


def test_validated_requires_local_chain():
    result = dn.classify_dnssec({
        "hostname": "example.com",
        "dnskey_count": 2,
        "ds_count": 1,
        "local_validation": "VALID",
        "resolver_reported_ad": True,
    })
    assert result["status"] == dn.STATUS_VALIDATED
    assert result["validation_source"] == "LOCAL CRYPTOGRAPHIC CHAIN"
    assert "RESOLVER-REPORTED" in result["ad_label"]


def test_records_alone_do_not_prove_validation():
    result = dn.classify_dnssec({
        "hostname": "signed.example",
        "dnskey_count": 3,
        "ds_count": 1,
        "local_validation": "INCOMPLETE",
        "resolver_reported_ad": False,
    })
    assert result["status"] == dn.STATUS_SIGNED_NOT_VALIDATED
    assert result["validation_source"] != "LOCAL CRYPTOGRAPHIC CHAIN"


def test_ad_flag_is_resolver_report_not_local_proof():
    result = dn.classify_dnssec({
        "hostname": "signed.example",
        "dnskey_count": 2,
        "ds_count": 1,
        "local_validation": "UNAVAILABLE",
        "resolver_reported_ad": True,
    })
    assert result["status"] == dn.STATUS_SIGNED_NOT_VALIDATED
    assert result["ad_label"] == "RESOLVER-REPORTED VALIDATION (AD FLAG)"
    assert "LOCAL" not in result["validation_source"]


def test_not_enabled_when_no_key_and_no_ds():
    result = dn.classify_dnssec({
        "hostname": "unsigned.example",
        "dnskey_count": 0,
        "ds_count": 0,
        "dnskey_error": "NO_ANSWER",
        "ds_error": "NO_ANSWER",
        "local_validation": "INCOMPLETE",
    })
    assert result["status"] == dn.STATUS_NOT_ENABLED


def test_root_anchor_unavailable_is_not_unsigned():
    result = dn.classify_dnssec({
        "hostname": "example.com",
        "dnskey_count": 0,
        "ds_count": 0,
        "local_validation": "INCOMPLETE",
        "local_errors": ["root DNSKEY not available (SERVFAIL)"],
    })
    assert result["status"] == dn.STATUS_INDETERMINATE
    assert "trust anchor" in result["reason"]


def test_missing_ds_means_signed_but_not_validated():
    result = dn.classify_dnssec({
        "hostname": "island.example",
        "dnskey_count": 2,
        "ds_count": 0,
        "local_validation": "INCOMPLETE",
    })
    assert result["status"] == dn.STATUS_SIGNED_NOT_VALIDATED
    assert "no DS" in result["reason"]


def test_ds_without_dnskey_is_validation_failure():
    result = dn.classify_dnssec({
        "hostname": "broken.example",
        "dnskey_count": 0,
        "ds_count": 1,
        "dnskey_error": "NO_ANSWER",
        "local_validation": "FAILED",
    })
    assert result["status"] == dn.STATUS_FAILED


def test_resolver_servfail_on_signed_zone_is_reported_failure():
    result = dn.classify_dnssec({
        "hostname": "dnssec-failed.example",
        "dnskey_count": 0,
        "ds_count": 1,
        "dnskey_error": "SERVFAIL",
        "local_validation": "FAILED",
    })
    assert result["status"] == dn.STATUS_FAILED
    assert "SERVFAIL" in result["reason"] or "resolver" in result["reason"].lower()


def test_invalid_signature_is_validation_failure():
    result = dn.classify_dnssec({
        "hostname": "tampered.example",
        "dnskey_count": 2,
        "ds_count": 1,
        "local_validation": "FAILED",
        "local_errors": ["A signature invalid: signature verification failed"],
    })
    assert result["status"] == dn.STATUS_FAILED
    assert "signature" in result["reason"].lower()


def test_lookup_failure_is_not_dnssec_enabled():
    result = dn.classify_dnssec({"hostname": "nope.invalid", "lookup_error": "NXDOMAIN"})
    assert result["status"] == dn.STATUS_LOOKUP_FAILED


def test_resolver_timeout_is_indeterminate():
    result = dn.classify_dnssec({"hostname": "slow.example", "lookup_error": "TIMEOUT"})
    assert result["status"] == dn.STATUS_INDETERMINATE


def test_unsupported_resolver_is_reported():
    result = dn.classify_dnssec({
        "hostname": "signed.example",
        "dnskey_count": 1,
        "ds_count": 1,
        "local_validation": "INCOMPLETE",
        "resolver_dnssec_data": False,
    })
    assert result["status"] == dn.STATUS_UNSUPPORTED


def test_insecure_delegation_below_signed_parent():
    result = dn.classify_dnssec({
        "hostname": "host.unsigned.example",
        "dnskey_count": 0,
        "ds_count": 0,
        "local_validation": "INSECURE",
        "insecure_at": "unsigned.example.",
    })
    assert result["status"] == dn.STATUS_NOT_ENABLED
    assert "unsigned.example" in result["reason"]


def test_nodata_is_indeterminate_not_signed():
    result = dn.classify_dnssec({
        "hostname": "empty.example",
        "dnskey_count": 2,
        "ds_count": 1,
        "nodata": True,
        "local_validation": "INCOMPLETE",
        "resolver_reported_ad": True,
    })
    assert result["status"] == dn.STATUS_INDETERMINATE


def test_every_status_is_in_the_public_list():
    assert set(dn.ALL_STATUSES) == {
        "DNSSEC VALIDATED",
        "DNSSEC SIGNED BUT NOT VALIDATED",
        "DNSSEC NOT ENABLED",
        "DNSSEC VALIDATION FAILED",
        "DNSSEC INDETERMINATE",
        "DNSSEC UNSUPPORTED",
        "DNS LOOKUP FAILED",
    }


def test_root_unavailable_still_collects_zone_evidence(monkeypatch):
    def fake_query(resolver, name, rtype):
        text = str(name)
        if rtype == "DNSKEY" and text == ".":
            return {
                "name": text, "type": rtype, "rrsets": [], "sigs": [],
                "nsec": False, "nsec3": False, "ad": False,
                "error": "SERVFAIL", "detail": None,
            }
        if text in ("com.", "example.com.") and rtype in ("DS", "DNSKEY"):
            return {
                "name": text, "type": rtype, "rrsets": [[None]], "sigs": [],
                "nsec": False, "nsec3": False, "ad": False,
                "error": None, "detail": None,
            }
        return {
            "name": text, "type": rtype, "rrsets": [], "sigs": [],
            "nsec": False, "nsec3": False, "ad": False,
            "error": "NO_ANSWER", "detail": None,
        }

    monkeypatch.setattr(dn, "_query", fake_query)
    result = dn._local_chain("example.com.", object())
    assert result["local_validation"] == "INCOMPLETE"
    assert "root DNSKEY" in result["errors"][0]
    assert result["dnskey_count"] == 1
    assert result["ds_count"] == 1
    assert result["signed_zone"] == "example.com."


# --- signature cryptography -------------------------------------------------

NAME = dns.name.from_text("example.test.")


def _signed_rrset(expiration_offset=3600):
    private = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    dnskey = dns.dnssec.make_dnskey(
        private.public_key(), dns.dnssec.Algorithm.RSASHA256, flags=257
    )
    keys = dns.rrset.from_rdata_list(NAME, 300, [dnskey])
    records = dns.rrset.from_rdata(NAME, 300, dns.rdata.from_text("IN", "A", "192.0.2.10"))
    now = time.time()
    sig = dns.dnssec.sign(
        records, private, NAME, dnskey,
        inception=now - 3600, expiration=now + expiration_offset,
    )
    return records, [sig], {NAME: keys}


def test_local_signature_verifies():
    records, sigs, keys = _signed_rrset()
    ok, error = dn._validate_rrset(records, sigs, keys)
    assert ok is True
    assert error is None


def test_modified_rrset_fails_verification():
    records, sigs, keys = _signed_rrset()
    records.add(dns.rdata.from_text("IN", "A", "203.0.113.9"))
    ok, error = dn._validate_rrset(records, sigs, keys)
    assert ok is False
    assert error


def test_expired_signature_fails_and_is_labelled():
    records, sigs, keys = _signed_rrset(expiration_offset=-3600)
    ok, error = dn._validate_rrset(records, sigs, keys)
    assert ok is False
    summary = dn.summarize_signatures(sigs)
    assert summary[0]["expired"] is True
    assert dn.signature_status(summary) == "EXPIRED"


def test_signature_summary_reports_type_and_expiry():
    _, sigs, _ = _signed_rrset()
    summary = dn.summarize_signatures(sigs)
    assert summary[0]["type_covered"] == "A"
    assert summary[0]["algorithm"] == "RSASHA256"
    assert summary[0]["expiration"].endswith("+00:00")
    assert dn.signature_status(summary) == "VALID"


def test_cname_chain_is_validated_with_the_zone_key():
    private = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    dnskey = dns.dnssec.make_dnskey(
        private.public_key(), dns.dnssec.Algorithm.RSASHA256, flags=257
    )
    keys = dns.rrset.from_rdata_list(NAME, 300, [dnskey])
    cname = dns.rrset.from_rdata(
        dns.name.from_text("www.example.test."),
        300,
        dns.rdata.from_text("IN", "CNAME", "origin.example.test."),
    )
    now = time.time()
    sig = dns.dnssec.sign(
        cname, private, NAME, dnskey, inception=now - 3600, expiration=now + 3600
    )
    pairs = [{"rrset": cname, "sigs": [sig]}]
    ok, error, targets = dn.validate_cname_chain(pairs, NAME, {NAME: keys})
    assert ok is True and error is None
    assert targets == ["origin.example.test."]

    cname.add(dns.rdata.from_text("IN", "CNAME", "tampered.example.test."))
    ok, error, _ = dn.validate_cname_chain(pairs, NAME, {NAME: keys})
    assert ok is False
    assert "signature" in error.lower()



# --- evidence plumbing ------------------------------------------------------

def test_inspect_dnssec_nxdomain_is_lookup_failed(monkeypatch):
    monkeypatch.setattr(dn, "_query", lambda resolver, name, rtype: {
        "name": str(name), "type": rtype, "rrsets": [], "sigs": [], "nsec": False,
        "nsec3": False, "ad": False, "error": "NXDOMAIN", "detail": None,
    })
    result = dn.inspect_dnssec("missing.invalid")
    assert result["status"] == dn.STATUS_LOOKUP_FAILED


def test_inspect_dnssec_not_enabled_without_records(monkeypatch):
    def fake_query(resolver, name, rtype):
        return {
            "name": str(name), "type": rtype, "rrsets": [], "sigs": [], "nsec": False,
            "nsec3": False, "ad": False, "error": "NO_ANSWER", "detail": None,
        }

    def fake_chain(hostname, resolver):
        return {
            "local_validation": "INCOMPLETE", "dnskey_count": 0, "ds_count": 0,
            "dnskey_error": "NO_ANSWER", "ds_error": "NO_ANSWER",
            "chain_steps": [], "signatures": [], "errors": [], "nodata": False,
        }

    monkeypatch.setattr(dn, "_query", fake_query)
    monkeypatch.setattr(dn, "_local_chain", fake_chain)
    result = dn.inspect_dnssec("unsigned.example")
    assert result["status"] == dn.STATUS_NOT_ENABLED


def test_dns_full_includes_dnssec_section(monkeypatch):
    import intelligence.dns.dns_intel as di

    monkeypatch.setattr(
        "intelligence.dns.dnssec.inspect_dnssec",
        lambda hostname, resolver=None, servers=None: {
            "hostname": hostname, "status": dn.STATUS_VALIDATED,
            "ad_label": "RESOLVER-REPORTED VALIDATION (AD FLAG)",
            "validation_source": "LOCAL CRYPTOGRAPHIC CHAIN",
        },
    )
    monkeypatch.setattr(di, "resolve_records_ex", lambda *a, **k: ([], None, "NO_ANSWER"))
    monkeypatch.setattr(di, "resolve_ptr", lambda ip: ([], "err"))
    result = di.dns_full("example.com")
    assert result["dnssec"]["status"] == dn.STATUS_VALIDATED


def test_format_lines_never_hide_the_status():
    lines = dn.format_dnssec_lines({
        "status": dn.STATUS_SIGNED_NOT_VALIDATED,
        "reason": "no DS at parent",
        "validation_source": "RECORDS AND RESOLVER BEHAVIOUR ONLY",
        "ad_label": "NO AD FLAG FROM RESOLVER",
        "confidence": "MEDIUM",
        "dnskey_count": 2,
        "ds_count": 0,
        "signatures": [],
    })
    text = "\n".join(lines)
    assert "DNSSEC STATUS: DNSSEC SIGNED BUT NOT VALIDATED" in text
    assert "RECORDS AND RESOLVER BEHAVIOUR ONLY" in text
