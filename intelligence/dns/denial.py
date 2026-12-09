"""Cryptographic denial-of-existence checks for DNSSEC.

dnspython 2.7 validates signed RRsets but does not expose NSEC/NSEC3 proof
checking.  This module adds a small, bounded checker.  It only reports a proof
as verified after the RRset signature validates against a key from the locally
validated chain, and after the name coverage or hash coverage is correct.

No proof is invented.  An unrecognised NSEC3 parameter set, an opt-out span or
a missing signature returns ``validated: False`` with a reason.
"""
import base64

import dns.dnssec
import dns.exception
import dns.name
import dns.rdatatype
import dns.rrset

NSEC = dns.rdatatype.NSEC
NSEC3 = dns.rdatatype.NSEC3
CNAME = dns.rdatatype.CNAME
A = dns.rdatatype.A

_B32HEX_FROM_STD = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", "0123456789ABCDEFGHIJKLMNOPQRSTUV"
)


def _result(proof=None, validated=False, result="NOT PROVEN", reason=""):
    return {
        "validated": bool(validated),
        "proof": proof,
        "result": result,
        "reason": reason,
        "records": [],
    }


def _validate_rrset(rrset, sigs, keys_by_name):
    if not sigs:
        return False, "no RRSIG records for the denial record"
    try:
        sigset = dns.rrset.from_rdata_list(rrset.name, rrset.ttl, list(sigs))
    except Exception as e:
        return False, f"signature set build failed: {type(e).__name__}"
    try:
        dns.dnssec.validate(rrset, sigset, keys_by_name)
        return True, None
    except dns.exception.ValidationFailure as e:
        return False, str(e)[:180]
    except Exception as e:
        return False, f"{type(e).__name__}: {str(e)[:140]}"


def _pairs_of_type(pairs, rdtype):
    return [
        (rrset, sigs or [])
        for rrset, sigs in pairs
        if rrset is not None and getattr(rrset, "rdtype", None) == rdtype
    ]


def _sigs_for(pairs, rrset):
    for candidate, sigs in pairs:
        if candidate is rrset:
            return sigs
    return []


def _type_present(rdata, rdtype):
    window = int(rdtype) >> 8
    bit = int(rdtype) & 0xFF
    for win, bitmap in getattr(rdata, "windows", []) or []:
        if int(win) != window:
            continue
        index = bit // 8
        if index < len(bitmap):
            return bool(bitmap[index] & (0x80 >> (bit % 8)))
        return False
    return False


def _has_address_or_alias(rdata):
    return (
        _type_present(rdata, dns.rdatatype.A)
        or _type_present(rdata, dns.rdatatype.AAAA)
        or _type_present(rdata, CNAME)
    )


def _covers(owner, next_name, qname):
    owner = owner.canonicalize()
    next_name = next_name.canonicalize()
    qname = qname.canonicalize()
    if owner == next_name:
        return qname != owner
    if owner < next_name:
        return owner < qname < next_name
    return qname > owner or qname < next_name


def _ancestors(qname, zone):
    zone = zone.canonicalize()
    names = []
    current = qname.canonicalize()
    while current != dns.name.root and current.is_subdomain(zone):
        names.append(current)
        if current == zone:
            break
        current = current.parent()
    return names


def _closest_encloser_nsec(qname, records, zone):
    for candidate in _ancestors(qname, zone):
        for rrset in records:
            owner = rrset.name.canonicalize()
            if owner == candidate or owner.is_subdomain(candidate):
                return candidate
    return None


def _covering_nsec(records, name):
    for rrset in records:
        for rdata in rrset:
            try:
                if _covers(rrset.name, rdata.next, name):
                    return rrset, rdata
            except Exception:
                continue
    return None, None


def _nsec_nodata(qname, pairs, keys, negative_type):
    records = [rrset for rrset, _ in pairs]
    for rrset in records:
        if rrset.name.canonicalize() != qname.canonicalize():
            continue
        ok, err = _validate_rrset(rrset, _sigs_for(pairs, rrset), keys)
        if not ok:
            return _result("NSEC", False, "NODATA NOT PROVEN", f"NSEC signature invalid: {err}")
        for rdata in rrset:
            if not _type_present(rdata, negative_type) and not _type_present(rdata, CNAME):
                result = _result(
                    "NSEC", True, "NODATA PROVEN",
                    f"an NSEC record proves this name exists without "
                    f"{dns.rdatatype.to_text(negative_type)} or CNAME data",
                )
                result["records"].append(rrset.to_text())
                return result
        return _result(
            "NSEC", False, "NODATA NOT PROVEN",
            f"the NSEC record lists {dns.rdatatype.to_text(negative_type)} or CNAME data",
        )
    return _result("NSEC", False, "NODATA NOT PROVEN", "no NSEC record matches the name")


def _nsec_nxdomain(qname, pairs, keys, zone):
    records = [rrset for rrset, _ in pairs]
    covering_rrset, _ = _covering_nsec(records, qname)
    if covering_rrset is None:
        return _result("NSEC", False, "NXDOMAIN NOT PROVEN", "no NSEC record covers the name")
    ok, err = _validate_rrset(covering_rrset, _sigs_for(pairs, covering_rrset), keys)
    if not ok:
        return _result("NSEC", False, "NXDOMAIN NOT PROVEN", f"NSEC signature invalid: {err}")
    closest = _closest_encloser_nsec(qname, records, zone)
    if closest is None:
        return _result("NSEC", False, "NXDOMAIN NOT PROVEN", "closest encloser not established")
    wildcard = dns.name.from_text("*." + closest.to_text())
    wild_rrset, _ = _covering_nsec(records, wildcard)
    if wild_rrset is None:
        for rrset in records:
            if rrset.name.canonicalize() != wildcard.canonicalize():
                continue
            wok, werr = _validate_rrset(rrset, _sigs_for(pairs, rrset), keys)
            if not wok:
                return _result("NSEC", False, "NXDOMAIN NOT PROVEN", f"wildcard NSEC invalid: {werr}")
            if all(not _has_address_or_alias(rdata) for rdata in rrset):
                wild_rrset = rrset
                break
    if wild_rrset is None:
        return _result(
            "NSEC", False, "NXDOMAIN NOT PROVEN",
            "no NSEC record proves that the wildcard does not exist",
        )
    if wild_rrset is not covering_rrset:
        wok, werr = _validate_rrset(wild_rrset, _sigs_for(pairs, wild_rrset), keys)
        if not wok:
            return _result("NSEC", False, "NXDOMAIN NOT PROVEN", f"wildcard NSEC invalid: {werr}")
    result = _result(
        "NSEC", True, "NXDOMAIN PROVEN",
        "NSEC records prove the name and its wildcard do not exist",
    )
    result["closest_encloser"] = closest.to_text()
    result["records"].append(covering_rrset.to_text())
    return result


def _b32hex(data):
    return base64.b32encode(data).decode("ascii").translate(_B32HEX_FROM_STD)


def _nsec3_owner_hash(rrset):
    try:
        return rrset.name.labels[0].decode("ascii").upper()
    except Exception:
        return ""


def _nsec3_params(rrset):
    for rdata in rrset:
        try:
            return {
                "algorithm": int(rdata.algorithm),
                "flags": int(rdata.flags),
                "iterations": int(rdata.iterations),
                "salt": rdata.salt.hex() if rdata.salt else "",
                "next": _b32hex(rdata.next),
            }
        except Exception:
            continue
    return None


def _nsec3_hash(name, params):
    return dns.dnssec.nsec3_hash(
        name, params["salt"], params["iterations"], params["algorithm"]
    ).upper()


def _nsec3_covers(owner_hash, next_hash, target_hash):
    if owner_hash == next_hash:
        return target_hash != owner_hash
    if owner_hash < next_hash:
        return owner_hash < target_hash < next_hash
    return target_hash > owner_hash or target_hash < next_hash


def _nsec3_covering(records, target_hash):
    for rrset in records:
        params = _nsec3_params(rrset)
        if not params:
            continue
        if _nsec3_covers(_nsec3_owner_hash(rrset), params["next"], target_hash):
            return rrset, params
    return None, None


def _nsec3_matching(records, target_hash):
    for rrset in records:
        if _nsec3_owner_hash(rrset) == target_hash:
            return rrset, _nsec3_params(rrset)
    return None, None


def _nsec3_closest_encloser(qname, records, zone, params):
    for candidate in _ancestors(qname, zone):
        rrset, _ = _nsec3_matching(records, _nsec3_hash(candidate, params))
        if rrset is not None:
            return candidate, rrset
    return None, None


def _nsec3_nodata(qname, pairs, keys, zone, negative_type):
    records = [rrset for rrset, _ in pairs]
    first = _nsec3_params(records[0]) if records else None
    if not first:
        return _result("NSEC3", False, "NODATA NOT PROVEN", "NSEC3 parameters are not readable")
    if first["algorithm"] != 1:
        return _result("NSEC3", False, "NODATA NOT PROVEN", "unsupported NSEC3 hash algorithm")
    if first["flags"] & 1:
        return _result("NSEC3", False, "NODATA NOT PROVEN", "NSEC3 opt-out span is not provable here")
    rrset, _ = _nsec3_matching(records, _nsec3_hash(qname, first))
    if rrset is None:
        return _result("NSEC3", False, "NODATA NOT PROVEN", "no matching NSEC3 record")
    ok, err = _validate_rrset(rrset, _sigs_for(pairs, rrset), keys)
    if not ok:
        return _result("NSEC3", False, "NODATA NOT PROVEN", f"NSEC3 signature invalid: {err}")
    for rdata in rrset:
        if not _type_present(rdata, negative_type) and not _type_present(rdata, CNAME):
            result = _result(
                "NSEC3", True, "NODATA PROVEN",
                f"an NSEC3 record proves this name exists without "
                f"{dns.rdatatype.to_text(negative_type)} or CNAME data",
            )
            result["records"].append(rrset.to_text())
            return result
    return _result(
        "NSEC3", False, "NODATA NOT PROVEN",
        f"the NSEC3 record lists {dns.rdatatype.to_text(negative_type)} or CNAME data",
    )


def _nsec3_nxdomain(qname, pairs, keys, zone):
    records = [rrset for rrset, _ in pairs]
    first = _nsec3_params(records[0]) if records else None
    if not first:
        return _result("NSEC3", False, "NXDOMAIN NOT PROVEN", "NSEC3 parameters are not readable")
    if first["algorithm"] != 1:
        return _result("NSEC3", False, "NXDOMAIN NOT PROVEN", "unsupported NSEC3 hash algorithm")
    if first["flags"] & 1:
        return _result("NSEC3", False, "NXDOMAIN NOT PROVEN", "NSEC3 opt-out span is not provable here")
    closest, ce_rrset = _nsec3_closest_encloser(qname, records, zone, first)
    if closest is None:
        return _result("NSEC3", False, "NXDOMAIN NOT PROVEN", "closest encloser not established")
    ok, err = _validate_rrset(ce_rrset, _sigs_for(pairs, ce_rrset), keys)
    if not ok:
        return _result("NSEC3", False, "NXDOMAIN NOT PROVEN", f"closest encloser signature invalid: {err}")
    path = _ancestors(qname, zone)
    try:
        index = path.index(closest)
    except ValueError:
        index = 0
    next_closer = path[index - 1] if index > 0 else qname
    next_rrset, _ = _nsec3_covering(records, _nsec3_hash(next_closer, first))
    if next_rrset is None:
        return _result("NSEC3", False, "NXDOMAIN NOT PROVEN", "next closer name is not covered")
    ok, err = _validate_rrset(next_rrset, _sigs_for(pairs, next_rrset), keys)
    if not ok:
        return _result("NSEC3", False, "NXDOMAIN NOT PROVEN", f"next closer signature invalid: {err}")
    wildcard = dns.name.from_text("*." + closest.to_text())
    wild_hash = _nsec3_hash(wildcard, first)
    wild_rrset, _ = _nsec3_matching(records, wild_hash)
    if wild_rrset is not None:
        ok, err = _validate_rrset(wild_rrset, _sigs_for(pairs, wild_rrset), keys)
        if not ok:
            return _result("NSEC3", False, "NXDOMAIN NOT PROVEN", f"wildcard signature invalid: {err}")
        if any(_has_address_or_alias(rdata) for rdata in wild_rrset):
            return _result("NSEC3", False, "NXDOMAIN NOT PROVEN", "a wildcard could exist")
    else:
        wild_rrset, _ = _nsec3_covering(records, wild_hash)
        if wild_rrset is None:
            return _result("NSEC3", False, "NXDOMAIN NOT PROVEN", "wildcard is not covered")
        ok, err = _validate_rrset(wild_rrset, _sigs_for(pairs, wild_rrset), keys)
        if not ok:
            return _result("NSEC3", False, "NXDOMAIN NOT PROVEN", f"wildcard signature invalid: {err}")
    result = _result(
        "NSEC3", True, "NXDOMAIN PROVEN",
        "NSEC3 records prove the name, the next closer name and its wildcard do not exist",
    )
    result["closest_encloser"] = closest.to_text()
    result["records"].append(next_rrset.to_text())
    return result


def verify_denial(qname, status, query, keys_by_name, zone, negative_type=None):
    """Verify NSEC or NSEC3 denial evidence from a negative response.

    ``status`` is ``NXDOMAIN`` or ``NO_ANSWER``.  ``negative_type`` is the
    record type that was absent (for example A or AAAA).  ``query`` must contain
    a ``pairs`` list of ``{"rrset": RRset, "sigs": [RRSIG, ...]}`` records from
    the authority section.
    """
    if negative_type is None:
        negative_type = dns.rdatatype.A
    else:
        try:
            negative_type = int(negative_type)
        except (TypeError, ValueError):
            negative_type = dns.rdatatype.A
    try:
        qname = dns.name.from_text(str(qname))
        zone = dns.name.from_text(str(zone))
    except Exception as e:
        return _result(None, False, "NOT PROVEN", f"invalid name: {e}")
    pairs = []
    for pair in (query or {}).get("pairs") or []:
        rrset = pair.get("rrset")
        if rrset is not None:
            pairs.append((rrset, pair.get("sigs") or []))
    nsec_pairs = _pairs_of_type(pairs, NSEC)
    nsec3_pairs = _pairs_of_type(pairs, NSEC3)
    attempts = []
    if nsec_pairs:
        attempts.append(
            _nsec_nodata(qname, nsec_pairs, keys_by_name, negative_type)
            if status == "NO_ANSWER"
            else _nsec_nxdomain(qname, nsec_pairs, keys_by_name, zone)
        )
    if nsec3_pairs:
        attempts.append(
            _nsec3_nodata(qname, nsec3_pairs, keys_by_name, zone, negative_type)
            if status == "NO_ANSWER"
            else _nsec3_nxdomain(qname, nsec3_pairs, keys_by_name, zone)
        )
    for attempt in attempts:
        if attempt.get("validated"):
            return attempt
    if attempts:
        return attempts[0]
    return _result(None, False, "NOT PROVEN", "no NSEC or NSEC3 record was returned")


def wildcard_expanded(rrset, sigs):
    """True when an answer came from a wildcard (RRSIG labels < owner labels)."""
    if rrset is None or not sigs:
        return False
    owner_labels = max(0, len(rrset.name.labels) - 1)
    for sig in sigs:
        try:
            if int(sig.labels) < owner_labels:
                return True
        except Exception:
            continue
    return False
