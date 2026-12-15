"""Cryptographic NSEC/NSEC3 denial-of-existence tests.

Every RRset here is signed with a locally generated key.  No network is used.
These tests check that a proof is only accepted after its signature validates.
"""
import base64
import time

import dns.dnssec
import dns.name
import dns.rdata
import dns.rrset
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from intelligence.dns import denial
from intelligence.dns import dnssec as dn

ZONE = dns.name.from_text("example.test.")


def _b32hex_to_std(value):
    table = str.maketrans(
        "0123456789ABCDEFGHIJKLMNOPQRSTUV", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    )
    return base64.b32encode(base64.b32decode(value.translate(table))).decode("ascii")


@pytest.fixture(scope="module")
def signer():
    private = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    dnskey = dns.dnssec.make_dnskey(
        private.public_key(), dns.dnssec.Algorithm.RSASHA256, flags=257
    )
    keys = dns.rrset.from_rdata_list(ZONE, 300, [dnskey])
    return private, dnskey, {ZONE: keys}


def _signed(signer, owner, rdtype, text):
    private, dnskey, _ = signer
    rdata = dns.rdata.from_text("IN", rdtype, text)
    rrset = dns.rrset.from_rdata(dns.name.from_text(owner), 300, rdata)
    now = time.time()
    sig = dns.dnssec.sign(
        rrset, private, ZONE, dnskey, inception=now - 3600, expiration=now + 3600
    )
    return rrset, sig


def _pairs(*items):
    return {"pairs": [{"rrset": rrset, "sigs": [sig]} for rrset, sig in items]}


def test_nsec_nodata_is_proven_after_signature_check(signer):
    qname = dns.name.from_text("www.example.test.")
    rrset, sig = _signed(signer, "www.example.test.", "NSEC",
                         "zzz.example.test. NS SOA RRSIG NSEC DNSKEY")
    result = denial.verify_denial(qname, "NO_ANSWER", _pairs((rrset, sig)), signer[2], ZONE)
    assert result["validated"] is True
    assert result["result"] == "NODATA PROVEN"
    assert result["proof"] == "NSEC"


def test_nsec_nodata_with_address_type_is_not_proven(signer):
    qname = dns.name.from_text("www.example.test.")
    rrset, sig = _signed(signer, "www.example.test.", "NSEC",
                         "zzz.example.test. A NS SOA RRSIG NSEC DNSKEY")
    result = denial.verify_denial(qname, "NO_ANSWER", _pairs((rrset, sig)), signer[2], ZONE)
    assert result["validated"] is False
    assert "A or CNAME" in result["reason"]


def test_nsec_nodata_for_a_ignores_an_existing_aaaa_type(signer):
    qname = dns.name.from_text("www.example.test.")
    rrset, sig = _signed(signer, "www.example.test.", "NSEC",
                         "zzz.example.test. AAAA NS SOA RRSIG NSEC DNSKEY")
    result = denial.verify_denial(
        qname, "NO_ANSWER", _pairs((rrset, sig)), signer[2], ZONE,
        negative_type=dns.rdatatype.A,
    )
    assert result["validated"] is True
    result = denial.verify_denial(
        qname, "NO_ANSWER", _pairs((rrset, sig)), signer[2], ZONE,
        negative_type=dns.rdatatype.AAAA,
    )
    assert result["validated"] is False


def test_tampered_nsec_is_not_proven(signer):
    qname = dns.name.from_text("www.example.test.")
    rrset, sig = _signed(signer, "www.example.test.", "NSEC",
                         "zzz.example.test. NS SOA RRSIG NSEC DNSKEY")
    rrset.add(dns.rdata.from_text("IN", "NSEC", "aaa.example.test. NS"))
    result = denial.verify_denial(qname, "NO_ANSWER", _pairs((rrset, sig)), signer[2], ZONE)
    assert result["validated"] is False
    assert "signature" in result["reason"].lower()


def test_nsec_nxdomain_needs_name_and_wildcard_proof(signer):
    qname = dns.name.from_text("nope.example.test.")
    covering, sig1 = _signed(signer, "n.example.test.", "NSEC",
                             "z.example.test. NS SOA RRSIG NSEC DNSKEY")
    wildcard, sig2 = _signed(signer, "example.test.", "NSEC",
                             "a.example.test. NS SOA RRSIG NSEC DNSKEY")
    result = denial.verify_denial(
        qname, "NXDOMAIN", _pairs((covering, sig1), (wildcard, sig2)), signer[2], ZONE
    )
    assert result["validated"] is True
    assert result["result"] == "NXDOMAIN PROVEN"
    assert result["closest_encloser"] == "example.test."


def test_nsec_nxdomain_without_wildcard_proof_is_not_proven(signer):
    qname = dns.name.from_text("nope.example.test.")
    covering, sig1 = _signed(signer, "n.example.test.", "NSEC",
                             "z.example.test. NS SOA RRSIG NSEC DNSKEY")
    result = denial.verify_denial(qname, "NXDOMAIN", _pairs((covering, sig1)), signer[2], ZONE)
    assert result["validated"] is False
    assert "wildcard" in result["reason"]


def test_nsec3_nodata_is_proven_after_signature_check(signer):
    qname = dns.name.from_text("www.example.test.")
    hashed = dns.dnssec.nsec3_hash(qname, "", 0, 1)
    next_value = _b32hex_to_std(hashed)
    rrset, sig = _signed(
        signer, hashed + ".example.test.", "NSEC3",
        f"1 0 0 - {next_value} NS SOA RRSIG NSEC3 DNSKEY",
    )
    result = denial.verify_denial(qname, "NO_ANSWER", _pairs((rrset, sig)), signer[2], ZONE)
    assert result["validated"] is True
    assert result["proof"] == "NSEC3"


def test_nsec3_opt_out_is_not_claimed_as_a_proof(signer):
    qname = dns.name.from_text("www.example.test.")
    hashed = dns.dnssec.nsec3_hash(qname, "", 0, 1)
    rrset, sig = _signed(
        signer, hashed + ".example.test.", "NSEC3",
        f"1 1 0 - {_b32hex_to_std(hashed)} NS SOA RRSIG NSEC3 DNSKEY",
    )
    result = denial.verify_denial(qname, "NO_ANSWER", _pairs((rrset, sig)), signer[2], ZONE)
    assert result["validated"] is False
    assert "opt-out" in result["reason"]


def test_nsec3_nxdomain_is_proven_with_all_required_cover(signer):
    qname = dns.name.from_text("x.nope.example.test.")
    closest = dns.name.from_text("example.test.")
    hashed = dns.dnssec.nsec3_hash(closest, "", 0, 1)
    rrset, sig = _signed(
        signer, hashed + ".example.test.", "NSEC3",
        f"1 0 0 - {_b32hex_to_std('VVVVVVVV')} NS SOA RRSIG NSEC3 DNSKEY",
    )
    result = denial.verify_denial(
        qname, "NXDOMAIN", _pairs((rrset, sig)), signer[2], ZONE
    )
    assert result["validated"] is True
    assert result["result"] == "NXDOMAIN PROVEN"


def test_wildcard_answer_is_not_called_validated_without_a_proof():
    result = dn.classify_dnssec({
        "hostname": "wild.example",
        "dnskey_count": 2,
        "ds_count": 1,
        "local_validation": "INCOMPLETE",
        "wildcard_expanded": True,
        "wildcard_unproven": True,
    })
    assert result["status"] == dn.STATUS_INDETERMINATE
    assert result["wildcard_unproven"] is True
    assert "wildcard" in result["reason"]


def test_nodata_proof_keeps_status_indeterminate_but_records_evidence():
    result = dn.classify_dnssec({
        "hostname": "empty.example",
        "dnskey_count": 2,
        "ds_count": 1,
        "local_validation": "INCOMPLETE",
        "nodata": True,
        "denial_proof": {
            "validated": True,
            "proof": "NSEC3",
            "result": "NODATA PROVEN",
            "reason": "signed proof",
        },
    })
    assert result["status"] == dn.STATUS_INDETERMINATE
    assert result["denial_proof_validated"] is True
    assert "NODATA" in result["reason"]


def test_format_lines_show_proof_and_budget():
    lines = dn.format_dnssec_lines({
        "status": dn.STATUS_INDETERMINATE,
        "reason": "no address record",
        "denial_proof": {"validated": True, "proof": "NSEC", "result": "NODATA PROVEN"},
        "query_budget": {"queries": 7, "max_queries": 40, "elapsed_seconds": 1.2},
        "signatures": [],
    })
    text = "\n".join(lines)
    assert "Denial proof: NODATA PROVEN (NSEC)" in text
    assert "Query budget: 7/40" in text
