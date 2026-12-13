"""DNSSEC intelligence with a real local chain-of-trust check.

The module separates three different facts:

* DNSSEC records exist (DNSKEY, DS, RRSIG, NSEC/NSEC3).
* The local code verified the signatures from the root trust anchor down.
* The resolver set the Authenticated Data (AD) flag.

Only the second fact proves validation here.  An AD flag is always labelled
as a resolver report, never as local cryptographic validation.
"""
import contextvars
import time
from datetime import datetime, timezone

import dns.dnssec
import dns.exception
import dns.flags
import dns.name
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.rrset

from config.settings import Config
from intelligence.dns import denial

STATUS_VALIDATED = "DNSSEC VALIDATED"
STATUS_SIGNED_NOT_VALIDATED = "DNSSEC SIGNED BUT NOT VALIDATED"
STATUS_NOT_ENABLED = "DNSSEC NOT ENABLED"
STATUS_FAILED = "DNSSEC VALIDATION FAILED"
STATUS_INDETERMINATE = "DNSSEC INDETERMINATE"
STATUS_UNSUPPORTED = "DNSSEC UNSUPPORTED"
STATUS_LOOKUP_FAILED = "DNS LOOKUP FAILED"

ALL_STATUSES = (
    STATUS_VALIDATED,
    STATUS_SIGNED_NOT_VALIDATED,
    STATUS_NOT_ENABLED,
    STATUS_FAILED,
    STATUS_INDETERMINATE,
    STATUS_UNSUPPORTED,
    STATUS_LOOKUP_FAILED,
)

# IANA root zone trust anchors (RFC 9718 / root-anchors.xml, 2026 rollover).
ROOT_TRUST_ANCHORS = (
    {
        "key_tag": 20326,
        "algorithm": 8,
        "digest_type": 2,
        "digest": "e06d44b80b8f1d39a95c0b0d7c65d08458e880409bbc683457104237c7f8ec8d",
    },
    {
        "key_tag": 38696,
        "algorithm": 8,
        "digest_type": 2,
        "digest": "683d2d0acb8c9b712a1948b27f741219298d0a450d612c483af444a4c0fb2b16",
    },
)

RRSIG_ALGORITHMS = {
    5: "RSASHA1",
    7: "RSASHA1-NSEC3-SHA1",
    8: "RSASHA256",
    10: "RSASHA512",
    13: "ECDSAP256SHA256",
    14: "ECDSAP384SHA384",
    15: "ED25519",
    16: "ED448",
}

# Query bounds.  Every hop is limited, and the chain walk has a hard cap.
QUERY_TIMEOUT = int(getattr(Config, "DNSSEC_QUERY_TIMEOUT", 3) or 3)
QUERY_LIFETIME = int(getattr(Config, "DNSSEC_QUERY_LIFETIME", 5) or 5)
MAX_CHAIN_LABELS = int(getattr(Config, "DNSSEC_MAX_CHAIN_DEPTH", 5) or 5)
MAX_QUERIES = int(getattr(Config, "DNSSEC_MAX_QUERIES", 40) or 40)
TOTAL_TIMEOUT = int(getattr(Config, "DNSSEC_TOTAL_TIMEOUT", 12) or 12)
MAX_RESPONSE_RECORDS = int(getattr(Config, "DNSSEC_MAX_RECORDS", 8) or 8)
MAX_SIGNATURES_SHOWN = 4

# Per-call bounds.  contextvars keep concurrent scans independent without
# changing the public ``_query(resolver, name, rdtype)`` shape used by tests.
_ACTIVE_BUDGET = contextvars.ContextVar("dnssec_budget", default=None)
_ACTIVE_CANCEL = contextvars.ContextVar("dnssec_cancel", default=None)


def _budget_exhausted(budget):
    if budget is None:
        return None
    if budget["queries"] >= budget["max"]:
        return "QUERY BUDGET EXCEEDED"
    if time.time() - budget["started"] > budget["timeout"]:
        return "TIME BUDGET EXCEEDED"
    return None


def _cancelled():
    check = _ACTIVE_CANCEL.get()
    if check is None:
        return False
    try:
        return bool(check())
    except Exception:
        return False


def _now_iso():
    return datetime.now(timezone.utc).isoformat()


def _iso(ts):
    try:
        return datetime.fromtimestamp(float(ts), timezone.utc).isoformat()
    except Exception:
        return None


def _algorithm_text(number):
    try:
        return RRSIG_ALGORITHMS.get(int(number), str(int(number)))
    except Exception:
        return str(number)


def _make_resolver(servers=None):
    """Resolver with EDNS0 and the DO bit so DNSSEC records are returned."""
    r = dns.resolver.Resolver()
    r.timeout = QUERY_TIMEOUT
    r.lifetime = QUERY_LIFETIME
    if servers:
        r.nameservers = servers
    try:
        r.use_edns(edns=0, ednsflags=dns.flags.DO, payload=1232)
    except Exception:
        pass
    return r


def _collect_extras(response, out):
    """Collect RRSIG/NSEC/NSEC3 rdata, RRset/signature pairs and AD flags."""
    if response is None:
        return
    try:
        out["ad"] = bool(response.flags & dns.flags.AD)
        out["rcode"] = dns.rcode.to_text(response.rcode())
    except Exception:
        pass
    for section in (getattr(response, "answer", []), getattr(response, "authority", [])):
        sigs_by_key = {}
        rrsets = []
        for rrset in section:
            try:
                rtype = rrset.rdtype
            except Exception:
                continue
            if rtype == dns.rdatatype.RRSIG:
                for rdata in rrset:
                    out["sigs"].append(rdata)
                    try:
                        key = (str(rrset.name), int(rdata.type_covered))
                    except Exception:
                        continue
                    sigs_by_key.setdefault(key, []).append(rdata)
            elif rtype == dns.rdatatype.NSEC:
                out["nsec"] = True
                rrsets.append(rrset)
            elif rtype == dns.rdatatype.NSEC3:
                out["nsec3"] = True
                rrsets.append(rrset)
            else:
                rrsets.append(rrset)
        for rrset in rrsets:
            try:
                key = (str(rrset.name), int(rrset.rdtype))
            except Exception:
                key = None
            out["pairs"].append({
                "rrset": rrset,
                "sigs": sigs_by_key.get(key, []),
            })


def _query(resolver, name, rdtype):
    """One bounded DNS query.  Returns a plain evidence dict, never raises."""
    out = {
        "name": str(name),
        "type": rdtype,
        "rrsets": [],
        "sigs": [],
        "pairs": [],
        "nsec": False,
        "nsec3": False,
        "ad": None,
        "rcode": None,
        "error": None,
        "detail": None,
    }
    if _cancelled():
        out["error"] = "CANCELLED"
        return out
    budget = _ACTIVE_BUDGET.get()
    exhausted = _budget_exhausted(budget)
    if exhausted:
        out["error"] = exhausted
        return out
    if budget is not None:
        budget["queries"] += 1
    try:
        answer = resolver.resolve(name, rdtype)
    except dns.resolver.NXDOMAIN as e:
        out["error"] = "NXDOMAIN"
        try:
            _collect_extras(e.response(), out)
        except Exception:
            pass
        return out
    except dns.resolver.NoAnswer as e:
        out["error"] = "NO_ANSWER"
        try:
            _collect_extras(e.response(), out)
        except Exception:
            pass
        return out
    except dns.resolver.NoNameservers as e:
        out["error"] = "SERVFAIL"
        out["detail"] = str(e)[:200]
        return out
    except dns.exception.Timeout:
        out["error"] = "TIMEOUT"
        return out
    except Exception as e:  # unsupported EDNS, form error, policy, ...
        out["error"] = type(e).__name__
        out["detail"] = str(e)[:200]
        return out
    if answer.rrset is not None:
        out["rrsets"] = [answer.rrset]
    try:
        _collect_extras(answer.response, out)
    except Exception:
        pass
    if len(out["rrsets"]) > MAX_RESPONSE_RECORDS:
        out["rrsets"] = out["rrsets"][:MAX_RESPONSE_RECORDS]
    if len(out["pairs"]) > MAX_RESPONSE_RECORDS * 2:
        out["pairs"] = out["pairs"][:MAX_RESPONSE_RECORDS * 2]
    if not out["rrsets"] and out["error"] is None:
        out["error"] = "NO_ANSWER"
    return out


def summarize_signatures(sig_rdata, now=None):
    """Turn RRSIG rdata into report records.  Expiry is computed, not guessed."""
    now = float(now if now is not None else time.time())
    records = []
    for sig in sig_rdata or []:
        try:
            expiration = float(sig.expiration)
            inception = float(sig.inception)
        except Exception:
            continue
        records.append({
            "type_covered": dns.rdatatype.to_text(sig.type_covered),
            "key_tag": int(sig.key_tag),
            "algorithm": _algorithm_text(getattr(sig, "algorithm", "")),
            "algorithm_number": int(getattr(sig, "algorithm", 0) or 0),
            "signer": str(sig.signer),
            "inception": _iso(inception),
            "expiration": _iso(expiration),
            "expired": expiration < now,
            "not_yet_valid": inception > now,
            "expires_in_hours": round((expiration - now) / 3600.0, 1) if expiration >= now else 0,
        })
    return records


def signature_status(records):
    """Overall status of the collected signatures."""
    records = records or []
    if not records:
        return "NO SIGNATURES"
    if any(r.get("expired") for r in records):
        return "EXPIRED"
    if all(r.get("not_yet_valid") for r in records):
        return "NOT YET VALID"
    return "VALID"


def _anchor_keys(dnskey_rrset):
    """Return root DNSKEY rdata that match a published trust anchor DS."""
    matched = []
    for key in dnskey_rrset:
        try:
            key_tag = dns.dnssec.key_id(key)
        except Exception:
            continue
        for anchor in ROOT_TRUST_ANCHORS:
            if key_tag != anchor["key_tag"]:
                continue
            if int(getattr(key, "algorithm", 0)) != anchor["algorithm"]:
                continue
            try:
                ds = dns.dnssec.make_ds(dnskey_rrset.name, key, anchor["digest_type"], validating=True)
            except Exception:
                continue
            if ds.digest.hex().lower() == anchor["digest"]:
                matched.append(key)
                break
    return matched


def match_ds_to_keys(ds_rrset, dnskey_rrset):
    """Return DNSKEY rdata whose DS digest matches one of the parent DS records."""
    matched = []
    for key in dnskey_rrset:
        try:
            key_tag = dns.dnssec.key_id(key)
        except Exception:
            continue
        for ds in ds_rrset:
            if int(ds.key_tag) != key_tag:
                continue
            if int(ds.algorithm) != int(getattr(key, "algorithm", 0)):
                continue
            try:
                made = dns.dnssec.make_ds(dnskey_rrset.name, key, int(ds.digest_type), validating=True)
            except Exception:
                continue
            if made.digest.hex().lower() == ds.digest.hex().lower():
                matched.append(key)
                break
    return matched


def _keys_rrset(name, keys):
    """Build a DNSKEY RRset from selected keys for signature validation."""
    if not keys:
        return None
    return dns.rrset.from_rdata_list(name, 300, list(keys))


def _validate_rrset(rrset, sigs, keys_by_name):
    """Verify one RRset signature.  Returns (ok, error)."""
    if rrset is None:
        return False, "no RRset to verify"
    if not sigs:
        return False, "no RRSIG records present"
    try:
        sigset = dns.rrset.from_rdata_list(rrset.name, rrset.ttl, list(sigs))
    except Exception as e:
        return False, f"signature set build failed: {type(e).__name__}"
    try:
        dns.dnssec.validate(rrset, sigset, keys_by_name)
        return True, None
    except dns.exception.ValidationFailure as e:
        return False, str(e)[:200]
    except Exception as e:
        return False, f"{type(e).__name__}: {str(e)[:160]}"


def validate_cname_chain(pairs, signed_zone, keys_by_name):
    """Validate every CNAME RRset in an answer with the signed zone keys.

    Returns ``(ok, error, targets)``.  A CNAME in another zone is not claimed
    as validated here; its target needs a separate chain.
    """
    targets = []
    for pair in pairs or []:
        rrset = pair.get("rrset")
        if getattr(rrset, "rdtype", None) != dns.rdatatype.CNAME:
            continue
        if not rrset.name.is_subdomain(signed_zone):
            return False, f"CNAME owner {rrset.name} is outside {signed_zone}", targets
        ok, err = _validate_rrset(rrset, pair.get("sigs") or [], keys_by_name)
        if not ok:
            return False, f"CNAME signature invalid at {rrset.name}: {err}", targets
        try:
            targets.append(str(next(iter(rrset)).target))
        except Exception:
            targets.append(str(rrset.name))
    return True, None, targets


def _zone_candidates(hostname):
    """Ancestor names from the top-level domain down to the queried name."""
    try:
        name = dns.name.from_text(hostname)
    except Exception:
        return []
    if name == dns.name.root:
        return []
    cuts = []
    current = name
    while current != dns.name.root and len(cuts) < MAX_CHAIN_LABELS:
        cuts.append(current)
        current = current.parent()
    cuts.reverse()
    return cuts


def _target_rrset(resolver, hostname):
    """Fetch and summarize the address RRset that proves signed data."""
    for rtype in ("A", "AAAA"):
        q = _query(resolver, hostname, rtype)
        if q.get("rrsets"):
            return q, rtype
        if q.get("error") not in ("NO_ANSWER", None):
            return q, rtype
    return _query(resolver, hostname, "A"), "A"


def _local_chain(hostname, resolver):
    """Walk DS -> DNSKEY from the root trust anchor and verify the final RRset.

    Returns a dict with ``local_validation`` set to one of:
    VALID, FAILED, INSECURE, INCOMPLETE, UNAVAILABLE.
    """
    result = {
        "local_validation": "INCOMPLETE",
        "signed_zone": None,
        "insecure_at": None,
        "dnskey_count": 0,
        "ds_count": 0,
        "dnskey_error": None,
        "ds_error": None,
        "chain_steps": [],
        "errors": [],
        "signatures": [],
        "checked_rrset": None,
        "nodata": False,
        "nxdomain_proven": False,
        "denial_proof": None,
        "cname_chain": [],
        "wildcard_expanded": False,
        "wildcard_unproven": False,
        "root_anchor_tags": [a["key_tag"] for a in ROOT_TRUST_ANCHORS],
    }
    if _cancelled():
        result["local_validation"] = "INCOMPLETE"
        result["errors"].append("DNSSEC check cancelled")
        return result
    if dns is None or not hasattr(dns, "dnssec"):  # pragma: no cover - import guard
        result["local_validation"] = "UNAVAILABLE"
        result["errors"].append("dnspython DNSSEC support missing")
        return result
    try:
        root_dnskey = _query(resolver, dns.name.root, "DNSKEY")
    except Exception as e:
        result["local_validation"] = "UNAVAILABLE"
        result["errors"].append(f"root DNSKEY query failed: {e}")
        return result

    if not root_dnskey["rrsets"]:
        result["local_validation"] = "INCOMPLETE"
        result["errors"].append(f"root DNSKEY not available ({root_dnskey['error']})")
        # The chain cannot be validated without the trust anchor, but the
        # resolver may still return the zone's DS and DNSKEY records.  Walk
        # from the queried name upwards, stop at the first signed zone, and
        # keep that evidence so the report never claims "no DS" when the
        # lookup simply did not run.  Three bounded candidates only.
        for candidate in list(reversed(_zone_candidates(hostname)))[:3]:
            ds_q = _query(resolver, candidate, "DS")
            key_q = _query(resolver, candidate, "DNSKEY")
            ds_count = len(ds_q["rrsets"][0]) if ds_q.get("rrsets") else 0
            key_count = len(key_q["rrsets"][0]) if key_q.get("rrsets") else 0
            if not (ds_count or key_count):
                continue
            result["ds_count"] = ds_count
            result["ds_error"] = ds_q.get("error")
            result["chain_steps"].append({
                "zone": str(candidate),
                "ds": f"{ds_count} record(s)" if ds_count else "none returned",
                "dnskey": f"{key_count} key(s)" if key_count else "none returned",
                "signature": "NOT VERIFIED (root anchor unavailable)",
            })
            if key_count:
                result["dnskey_count"] = key_count
                result["dnskey_error"] = key_q.get("error")
                result["signed_zone"] = str(candidate)
                result["signatures"].extend(summarize_signatures(key_q.get("sigs")))
                break
        return result

    root_rrset = root_dnskey["rrsets"][0]
    anchors = _anchor_keys(root_rrset)
    if not anchors:
        result["local_validation"] = "FAILED"
        result["errors"].append("root DNSKEY does not match any published trust anchor")
        return result
    root_keys = _keys_rrset(root_rrset.name, anchors)
    ok, err = _validate_rrset(root_rrset, root_dnskey["sigs"], {root_rrset.name: root_keys})
    if not ok:
        result["local_validation"] = "FAILED"
        result["errors"].append(f"root DNSKEY signature invalid: {err}")
        return result
    result["chain_steps"].append({
        "zone": ".",
        "ds": "TRUST ANCHOR",
        "dnskey": f"{len(anchors)} anchor key(s)",
        "signature": "VALID",
    })

    # All keys in a validated DNSKEY RRset are trusted for signing data.
    parent_name, parent_keys = root_rrset.name, root_rrset
    signed_zone = None
    candidates = _zone_candidates(hostname)

    for index, candidate in enumerate(candidates):
        if _cancelled():
            result["local_validation"] = "INCOMPLETE"
            result["errors"].append("DNSSEC check cancelled during chain walk")
            return result
        budget = _ACTIVE_BUDGET.get()
        if _budget_exhausted(budget):
            result["local_validation"] = "INCOMPLETE"
            result["errors"].append("DNSSEC query or time budget exhausted during chain walk")
            return result
        ds_q = _query(resolver, candidate, "DS")
        is_last = index == len(candidates) - 1
        if not ds_q["rrsets"]:
            # No DS here.  A name with NS records is a real (insecure) delegation;
            # a name without NS is ordinary data inside the current signed zone.
            ns_q = _query(resolver, candidate, "NS")
            if ns_q.get("rrsets"):
                key_q = _query(resolver, candidate, "DNSKEY")
                result["dnskey_count"] = len(key_q["rrsets"][0]) if key_q.get("rrsets") else 0
                result["dnskey_error"] = key_q.get("error")
                result["ds_count"] = 0  # no DS at this delegation
                result["local_validation"] = "INSECURE"
                result["insecure_at"] = str(candidate)
                result["ds_error"] = ds_q.get("error")
                result["chain_steps"].append({
                    "zone": str(candidate),
                    "ds": "ABSENT (insecure delegation)",
                    "dnskey": f"{result['dnskey_count']} key(s) seen" if result["dnskey_count"] else "none",
                    "signature": "CHAIN STOPS",
                })
                return result
            if not is_last:
                result["chain_steps"].append({
                    "zone": str(candidate),
                    "ds": "ABSENT",
                    "dnskey": "not a zone cut (continuing)",
                    "signature": "NOT APPLICABLE",
                })
                continue
            # Last name is not a delegation: it is data inside the signed zone.
            break

        ds_rrset = ds_q["rrsets"][0]
        result["ds_count"] = len(ds_rrset)
        result["ds_error"] = None
        if not is_last:
            # Confirmed signed delegation.  Verify the DS signature with the parent.
            ok, err = _validate_rrset(ds_rrset, ds_q["sigs"], {parent_name: parent_keys})
            if not ok:
                result["local_validation"] = "FAILED"
                result["errors"].append(f"DS signature invalid at {candidate}: {err}")
                result["chain_steps"].append({
                    "zone": str(candidate),
                    "ds": f"{len(ds_rrset)} record(s)",
                    "dnskey": "not checked",
                    "signature": "INVALID",
                })
                return result

        child_dnskey = _query(resolver, candidate, "DNSKEY")
        if not child_dnskey["rrsets"]:
            result["dnskey_error"] = child_dnskey.get("error")
            result["local_validation"] = "FAILED"
            if child_dnskey.get("error") == "SERVFAIL":
                result["errors"].append(
                    f"resolver refused signed DNSKEY data at {candidate} (SERVFAIL); "
                    "this is an observed resolver validation failure, not a local proof"
                )
            else:
                result["errors"].append(
                    f"parent DS exists at {candidate} but DNSKEY is missing ({child_dnskey.get('error')})"
                )
            result["chain_steps"].append({
                "zone": str(candidate),
                "ds": f"{len(ds_rrset)} record(s)",
                "dnskey": "MISSING",
                "signature": "NOT VERIFIED",
            })
            return result

        child_rrset = child_dnskey["rrsets"][0]
        matched = match_ds_to_keys(ds_rrset, child_rrset)
        result["dnskey_count"] = len(child_rrset)
        result["dnskey_error"] = None
        if not matched:
            result["local_validation"] = "FAILED"
            result["errors"].append(f"no DNSKEY at {candidate} matches the parent DS record")
            result["chain_steps"].append({
                "zone": str(candidate),
                "ds": f"{len(ds_rrset)} record(s)",
                "dnskey": f"{len(child_rrset)} key(s), no DS match",
                "signature": "INVALID",
            })
            return result

        child_keys = _keys_rrset(child_rrset.name, matched)
        ok, err = _validate_rrset(child_rrset, child_dnskey["sigs"], {child_rrset.name: child_keys})
        if not ok:
            result["local_validation"] = "FAILED"
            result["errors"].append(f"DNSKEY self-signature invalid at {candidate}: {err}")
            result["chain_steps"].append({
                "zone": str(candidate),
                "ds": f"{len(ds_rrset)} record(s)",
                "dnskey": f"{len(matched)} matching key(s)",
                "signature": "INVALID",
            })
            return result

        result["signatures"].extend(summarize_signatures(child_dnskey["sigs"]))
        result["chain_steps"].append({
            "zone": str(candidate),
            "ds": f"{len(ds_rrset)} record(s)",
            "dnskey": f"{len(matched)} matching key(s)",
            "signature": "VALID",
        })
        parent_name, parent_keys = child_rrset.name, child_rrset
        signed_zone = child_rrset.name

    if signed_zone is None:
        result["local_validation"] = "INCOMPLETE"
        result["ds_count"] = 0
        result["errors"].append("no signed zone cut found for this name")
        return result

    # Final step: the address data of the queried name must be signed by the zone.
    target_q, rtype = _target_rrset(resolver, hostname)
    result["checked_rrset"] = rtype
    target_sigs = summarize_signatures(target_q.get("sigs"))
    result["signatures"].extend(target_sigs)
    rrset = target_q["rrsets"][0] if target_q.get("rrsets") else None
    keys_by_name = {signed_zone: parent_keys}
    if rrset is None:
        result["local_validation"] = "INCOMPLETE"
        # A negative answer is only useful with a cryptographically verified
        # denial proof.  A flag that says "NSEC was seen" is not a proof.
        if target_q.get("nsec") or target_q.get("nsec3"):
            try:
                negative_type = dns.rdatatype.from_text(rtype)
            except Exception:
                negative_type = dns.rdatatype.A
            proof = denial.verify_denial(
                hostname, target_q.get("error") or "NO_ANSWER", target_q,
                keys_by_name, signed_zone, negative_type=negative_type,
            )
            result["denial_proof"] = proof
            if proof.get("validated"):
                if target_q.get("error") == "NXDOMAIN":
                    result["nxdomain_proven"] = True
                else:
                    result["nodata"] = True
                result["errors"].append(
                    f"no {rtype} data; {proof.get('result')} ({proof.get('reason')})"
                )
                return result
            result["errors"].append(
                f"no {rtype} data; denial of existence was not proven: {proof.get('reason')}"
            )
            return result
        result["errors"].append(f"no {rtype} data to verify ({target_q.get('error')})")
        return result

    # CNAME chains must be signed by the same validated zone.  A target in a
    # different zone needs its own chain, so it is not claimed as validated.
    cname_pairs = [
        pair for pair in target_q.get("pairs") or []
        if getattr(pair.get("rrset"), "rdtype", None) == dns.rdatatype.CNAME
    ]
    if not rrset.name.is_subdomain(signed_zone):
        result["local_validation"] = "INCOMPLETE"
        result["errors"].append(
            f"answer owner {rrset.name} is outside the validated zone {signed_zone}; "
            "a CNAME target may need a separate chain"
        )
        return result
    c_ok, c_err, c_targets = validate_cname_chain(
        cname_pairs, signed_zone, keys_by_name
    )
    if not c_ok:
        result["local_validation"] = "INCOMPLETE" if "outside" in c_err else "FAILED"
        result["errors"].append(c_err)
        return result
    result["cname_chain"].extend(c_targets)

    answer_sigs = [
        sig for sig in (target_q.get("sigs") or [])
        if getattr(sig, "type_covered", None) == rrset.rdtype
    ]
    if not answer_sigs:
        result["local_validation"] = "FAILED"
        result["errors"].append(
            f"{rtype} answer from signed zone {signed_zone} has no RRSIG records"
        )
        return result

    # A wildcard-expanded answer needs a separate denial proof for the next
    # closer name.  Without that proof the answer is not called VALIDATED.
    if denial.wildcard_expanded(rrset, answer_sigs):
        result["wildcard_expanded"] = True
        result["wildcard_unproven"] = True
        result["local_validation"] = "INCOMPLETE"
        result["errors"].append(
            "the answer came from a wildcard; the wildcard-expansion proof was not established"
        )
        return result

    ok, err = _validate_rrset(rrset, answer_sigs, keys_by_name)
    if not ok:
        result["local_validation"] = "FAILED"
        result["errors"].append(f"{rtype} signature invalid: {err}")
        return result

    result["local_validation"] = "VALID"
    result["signed_zone"] = str(signed_zone)
    return result


def classify_dnssec(evidence):
    """Classify DNSSEC evidence into exactly one honest status.

    Never treats discovered records as proof of validation, and never treats a
    resolver AD flag as local cryptographic validation.
    """
    e = dict(evidence or {})
    dnskey_count = int(e.get("dnskey_count") or 0)
    ds_count = int(e.get("ds_count") or 0)
    local = e.get("local_validation") or "UNAVAILABLE"
    ad = e.get("resolver_reported_ad")
    lookup_error = e.get("lookup_error")
    dnskey_error = e.get("dnskey_error")
    ds_error = e.get("ds_error")
    dnssec_data = e.get("resolver_dnssec_data")
    proof = e.get("denial_proof") or {}
    proof_valid = bool(proof.get("validated"))
    local_errors = [str(err) for err in (e.get("local_errors") or [])]
    trust_anchor_unavailable = any(
        marker in " ".join(local_errors).lower()
        for marker in (
            "root dnskey not available", "root dnskey query failed",
            "root trust anchor", "trust anchor not available",
        )
    )

    status = STATUS_INDETERMINATE
    reason = "evidence is not sufficient for a DNSSEC conclusion"

    if lookup_error == "NXDOMAIN":
        status = STATUS_LOOKUP_FAILED
        reason = "the name does not exist (NXDOMAIN)"
        if e.get("nxdomain_proven"):
            reason += "; denial of existence was cryptographically verified"
    elif lookup_error == "CANCELLED" or any(
        marker in str(err) for err in (e.get("local_errors") or [])
        for marker in ("CANCELLED", "cancelled", "BUDGET EXCEEDED", "budget exhausted")
    ):
        status = STATUS_INDETERMINATE
        reason = "the DNSSEC check was cancelled or reached a configured resource limit"
    elif lookup_error in ("TIMEOUT", "SERVFAIL") and dnskey_count == 0 and ds_count == 0:
        status = STATUS_INDETERMINATE
        reason = f"DNS lookup did not complete ({lookup_error})"
    elif trust_anchor_unavailable:
        # The root DNSKEY could not be fetched or read.  That is a failed
        # check, not evidence that the zone is unsigned.
        status = STATUS_INDETERMINATE
        reason = (
            "the root DNSKEY or trust anchor could not be retrieved, so the "
            "chain of trust cannot be established"
        )
    elif ds_count > 0 and dnskey_count == 0:
        status = STATUS_FAILED
        if dnskey_error in ("SERVFAIL", "TIMEOUT"):
            reason = (
                f"a DS record exists but the resolver refused signed data ({dnskey_error}). "
                "This is an observed resolver validation failure, not a local proof."
            )
        else:
            reason = f"a DS record exists but DNSKEY data is missing ({dnskey_error or 'not returned'})"
    elif local == "FAILED":
        status = STATUS_FAILED
        reason = local_errors[0] if local_errors else "signature or chain-of-trust verification failed"
    elif local == "INSECURE" and dnskey_count > 0:
        status = STATUS_SIGNED_NOT_VALIDATED
        reason = (
            f"the zone at {e.get('insecure_at') or 'the parent'} is signed, but the "
            "parent has no DS record, so the chain of trust stops"
        )
    elif local == "INSECURE":
        status = STATUS_NOT_ENABLED
        reason = f"insecure delegation at {e.get('insecure_at') or 'the parent zone'} (no DS record)"
    elif e.get("wildcard_unproven"):
        status = STATUS_INDETERMINATE
        reason = (
            "the answer came from a wildcard, but the wildcard-expansion proof "
            "was not established, so the answer is not called VALIDATED"
        )
    elif e.get("nodata"):
        status = STATUS_INDETERMINATE
        reason = (
            "the zone chain verifies, but this name has no address record, "
            "so there is no address signature to verify"
        )
        if proof_valid:
            reason = (
                "this name has no A or AAAA record; the NODATA denial of existence "
                f"was cryptographically verified ({proof.get('proof')})"
            )
    elif dnskey_count == 0 and ds_count == 0:
        if dnskey_error in (None, "NO_ANSWER", "NXDOMAIN") and ds_error in (
            None, "NO_ANSWER", "NXDOMAIN"
        ):
            status = STATUS_NOT_ENABLED
            reason = "no DNSKEY at the zone and no DS at the parent"
        elif dnskey_error in ("TIMEOUT", "SERVFAIL") or ds_error in ("TIMEOUT", "SERVFAIL"):
            status = STATUS_INDETERMINATE
            reason = "DNSSEC records could not be retrieved (resolver failure)"
        else:
            status = STATUS_INDETERMINATE
            reason = f"DNSKEY lookup returned {dnskey_error or 'no data'}"
    elif dnskey_count > 0 and ds_count == 0:
        status = STATUS_SIGNED_NOT_VALIDATED
        reason = "signed DNSKEY data exists but the parent has no DS record (no chain of trust)"
    elif local == "VALID":
        status = STATUS_VALIDATED
        reason = "signatures verify from the root trust anchor to the answer"
    elif local in ("INCOMPLETE", "UNAVAILABLE"):
        if dnssec_data is False:
            status = STATUS_UNSUPPORTED
            reason = "the resolver did not return DNSSEC records (RRSIG missing)"
        elif ad is True:
            status = STATUS_SIGNED_NOT_VALIDATED
            reason = "resolver set the AD flag, but local cryptographic validation did not complete"
        else:
            status = STATUS_SIGNED_NOT_VALIDATED
            reason = "signatures exist, but local validation did not complete"
    else:
        status = STATUS_INDETERMINATE
        reason = "DNSSEC state could not be determined"

    return {
        **e,
        "status": status,
        "reason": reason,
        "validation_source": "LOCAL CRYPTOGRAPHIC CHAIN" if status == STATUS_VALIDATED else (
            "RECORDS AND RESOLVER BEHAVIOUR ONLY"
        ),
        "ad_label": (
            "RESOLVER-REPORTED VALIDATION (AD FLAG)" if ad is True
            else ("NO AD FLAG FROM RESOLVER" if ad is False else "RESOLVER AD FLAG UNKNOWN")
        ),
        "confidence": (
            "HIGH" if status == STATUS_VALIDATED
            else "MEDIUM" if status in (STATUS_SIGNED_NOT_VALIDATED, STATUS_NOT_ENABLED, STATUS_FAILED)
            else "LOW"
        ),
        "denial_proof": proof or None,
        "denial_proof_type": proof.get("proof") if proof else None,
        "denial_proof_result": proof.get("result") if proof else None,
        "denial_proof_validated": proof_valid,
        "wildcard_expanded": bool(e.get("wildcard_expanded")),
        "wildcard_unproven": bool(e.get("wildcard_unproven")),
        "cname_chain": e.get("cname_chain") or [],
        "timestamp": e.get("timestamp") or _now_iso(),
    }


def inspect_dnssec(hostname, resolver=None, servers=None, cancel_check=None):
    """Collect DNSSEC evidence for a name and classify it.

    This function does real network queries.  Use a mocked resolver or patch
    ``_query`` in unit tests.  Query count, chain depth, response records and
    total time are bounded by configuration.  ``cancel_check`` is a callable
    that returns True when the caller has cancelled the scan.
    """
    started = time.time()
    budget = {
        "queries": 0,
        "max": max(1, MAX_QUERIES),
        "timeout": max(1, TOTAL_TIMEOUT),
        "started": started,
    }
    budget_token = _ACTIVE_BUDGET.set(budget)
    cancel_token = _ACTIVE_CANCEL.set(cancel_check)
    try:
        result = _inspect_dnssec_impl(hostname, resolver=resolver, servers=servers)
    finally:
        _ACTIVE_BUDGET.reset(budget_token)
        _ACTIVE_CANCEL.reset(cancel_token)
    result["query_budget"] = {
        "queries": budget["queries"],
        "max_queries": budget["max"],
        "time_limit_seconds": budget["timeout"],
        "elapsed_seconds": round(time.time() - started, 2),
    }
    return result


def _inspect_dnssec_impl(hostname, resolver=None, servers=None):
    hostname = (hostname or "").strip().rstrip(".")
    evidence = {
        "hostname": hostname,
        "timestamp": _now_iso(),
        "local_validation": "UNAVAILABLE",
        "resolver_reported_ad": None,
        "resolver_dnssec_data": None,
        "resolver_validation": "UNKNOWN",
        "dnskey_count": 0,
        "ds_count": 0,
        "dnskey_records": [],
        "ds_records": [],
        "signatures": [],
        "chain_steps": [],
        "local_errors": [],
        "lookup_error": None,
        "nsec": False,
        "nsec3": False,
        "nodata": False,
        "nxdomain_proven": False,
        "denial_proof": None,
        "cname_chain": [],
        "wildcard_expanded": False,
        "wildcard_unproven": False,
    }
    if not hostname:
        evidence["lookup_error"] = "EMPTY_NAME"
        return classify_dnssec(evidence)
    if _cancelled():
        evidence["lookup_error"] = "CANCELLED"
        evidence["local_errors"] = ["DNSSEC check cancelled before the first query"]
        return classify_dnssec(evidence)

    try:
        r = resolver or _make_resolver(servers)
    except Exception as e:
        evidence["local_errors"] = [f"resolver setup failed: {e}"]
        return classify_dnssec(evidence)

    try:
        address_q = _query(r, hostname, "A")
    except Exception as e:
        evidence["local_errors"] = [f"address query failed: {e}"]
        return classify_dnssec(evidence)

    evidence["lookup_error"] = (
        address_q.get("error") if address_q.get("error") in ("NXDOMAIN", "TIMEOUT", "SERVFAIL") else None
    )
    evidence["resolver_reported_ad"] = address_q.get("ad")
    evidence["nsec"] = bool(address_q.get("nsec"))
    evidence["nsec3"] = bool(address_q.get("nsec3"))
    evidence["signatures"].extend(summarize_signatures(address_q.get("sigs")))
    if evidence["lookup_error"] in ("TIMEOUT", "SERVFAIL"):
        # The resolver refused normal data.  A parent DS record proves that the
        # zone must be signed, so the refusal is an observed validation failure.
        try:
            ds_probe = _query(r, hostname, "DS")
        except Exception:
            ds_probe = {}
        if ds_probe.get("rrsets"):
            evidence["ds_count"] = len(ds_probe["rrsets"][0])
            evidence["dnskey_error"] = evidence["lookup_error"]
            for ds in list(ds_probe["rrsets"][0])[:8]:
                evidence["ds_records"].append({
                    "key_tag": int(ds.key_tag),
                    "algorithm": _algorithm_text(ds.algorithm),
                    "digest_type": int(ds.digest_type),
                    "digest": ds.digest.hex()[:32] + "...",
                })
            evidence["resolver_dnssec_data"] = True
        evidence["local_errors"].append(f"address lookup failed: {evidence['lookup_error']}")
        return classify_dnssec(evidence)
    if evidence["lookup_error"] == "NXDOMAIN":
        evidence["local_errors"].append("address lookup failed: NXDOMAIN")
        return classify_dnssec(evidence)

    try:
        chain = _local_chain(hostname, r)
    except Exception as e:
        chain = {
            "local_validation": "INCOMPLETE",
            "local_errors": [f"local chain check failed: {type(e).__name__}: {e}"],
            "chain_steps": [],
            "signatures": [],
        }

    for key in (
        "local_validation", "signed_zone", "insecure_at", "dnskey_count", "ds_count",
        "dnskey_error", "ds_error", "chain_steps", "signatures", "checked_rrset", "nodata",
        "nxdomain_proven", "denial_proof", "cname_chain", "wildcard_expanded",
        "wildcard_unproven",
    ):
        if key in chain:
            evidence[key] = chain[key]
    evidence["local_errors"].extend(chain.get("errors") or chain.get("local_errors") or [])
    evidence["nsec"] = bool(evidence["nsec"] or chain.get("nsec"))
    evidence["nsec3"] = bool(evidence["nsec3"] or chain.get("nsec3"))

    # Record details for the report (bounded).
    dnskey_count = int(evidence.get("dnskey_count") or 0)
    if dnskey_count:
        q = _query(r, evidence.get("signed_zone") or hostname, "DNSKEY")
        if q.get("rrsets"):
            for key in list(q["rrsets"][0])[:8]:
                try:
                    evidence["dnskey_records"].append({
                        "key_tag": int(dns.dnssec.key_id(key)),
                        "algorithm": _algorithm_text(getattr(key, "algorithm", "")),
                        "flags": int(getattr(key, "flags", 0)),
                        "protocol": int(getattr(key, "protocol", 3)),
                    })
                except Exception:
                    continue
            if not evidence.get("signatures"):
                evidence["signatures"].extend(summarize_signatures(q.get("sigs")))
    if evidence.get("signed_zone"):
        q = _query(r, evidence["signed_zone"], "DS")
        if q.get("rrsets"):
            evidence["ds_count"] = len(q["rrsets"][0])
            for ds in list(q["rrsets"][0])[:8]:
                evidence["ds_records"].append({
                    "key_tag": int(ds.key_tag),
                    "algorithm": _algorithm_text(ds.algorithm),
                    "digest_type": int(ds.digest_type),
                    "digest": ds.digest.hex()[:32] + "...",
                })
        evidence["nsec"] = bool(evidence["nsec"] or q.get("nsec"))
        evidence["nsec3"] = bool(evidence["nsec3"] or q.get("nsec3"))

    # Does the resolver return DNSSEC records at all?
    has_records = bool(evidence["dnskey_count"] or evidence["ds_count"])
    has_sigs = bool(evidence.get("signatures"))
    if has_records:
        evidence["resolver_dnssec_data"] = has_sigs
    evidence["resolver_validation"] = (
        "VALIDATING (AD SET ON A RESPONSE)" if evidence["resolver_reported_ad"] is True
        else ("NOT REPORTED" if evidence["resolver_reported_ad"] is False else "UNKNOWN")
    )
    evidence["signature_status"] = signature_status(evidence.get("signatures"))
    return classify_dnssec(evidence)


def format_dnssec_lines(ds, indent="  "):
    """Compact report lines shared by host reports, Telegram views and exports."""
    if not ds:
        return ["DNSSEC: not assessed"]
    lines = [f"DNSSEC STATUS: {ds.get('status') or STATUS_INDETERMINATE}"]
    lines.append(f"{indent}Reason: {ds.get('reason')}")
    lines.append(f"{indent}Validation source: {ds.get('validation_source')}")
    lines.append(f"{indent}Resolver validation: {ds.get('ad_label')}")
    lines.append(f"{indent}Confidence: {ds.get('confidence')}")
    if ds.get("signed_zone"):
        lines.append(f"{indent}Signed zone: {ds.get('signed_zone')}")
    if ds.get("insecure_at"):
        lines.append(f"{indent}Insecure delegation at: {ds.get('insecure_at')}")
    lines.append(
        f"{indent}Records: DNSKEY={ds.get('dnskey_count', 0)} DS={ds.get('ds_count', 0)} "
        f"RRSIG={len(ds.get('signatures') or [])}"
    )
    nsec_bits = []
    if ds.get("nsec"):
        nsec_bits.append("NSEC")
    if ds.get("nsec3"):
        nsec_bits.append("NSEC3")
    lines.append(f"{indent}Denial-of-existence evidence: {', '.join(nsec_bits) or 'none seen'}")
    proof = ds.get("denial_proof") or {}
    if proof:
        lines.append(
            f"{indent}Denial proof: {proof.get('result')} ({proof.get('proof') or 'none'})"
        )
        if proof.get("reason"):
            lines.append(f"{indent}  {proof.get('reason')}")
    if ds.get("wildcard_expanded"):
        lines.append(
            f"{indent}Wildcard answer: yes; proof established: "
            f"{'NO' if ds.get('wildcard_unproven') else 'yes'}"
        )
    if ds.get("cname_chain"):
        cname_text = " -> ".join(ds.get("cname_chain"))
        lines.append(f"{indent}CNAME chain: {cname_text}")
    budget = ds.get("query_budget") or {}
    if budget:
        lines.append(
            f"{indent}Query budget: {budget.get('queries')}/{budget.get('max_queries')} "
            f"in {budget.get('elapsed_seconds')}s"
        )
    lines.append(f"{indent}Signature status: {ds.get('signature_status') or signature_status(ds.get('signatures'))}")
    for sig in (ds.get("signatures") or [])[:MAX_SIGNATURES_SHOWN]:
        state = "EXPIRED" if sig.get("expired") else ("NOT YET VALID" if sig.get("not_yet_valid") else "valid")
        lines.append(
            f"{indent}  - {sig.get('type_covered')} key {sig.get('key_tag')} "
            f"{sig.get('algorithm')} expires {sig.get('expiration')} ({state})"
        )
    for step in (ds.get("chain_steps") or [])[:6]:
        lines.append(
            f"{indent}Chain {step.get('zone')}: DS {step.get('ds')}, "
            f"DNSKEY {step.get('dnskey')}, signature {step.get('signature')}"
        )
    for err in (ds.get("local_errors") or [])[:3]:
        lines.append(f"{indent}Error: {err}")
    return lines
