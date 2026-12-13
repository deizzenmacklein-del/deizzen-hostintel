"""Response-driven discovery and infrastructure intelligence.

The package keeps three responsibilities separate:

``extractor``
    Parses real response content (HTML, JavaScript, CSS, JSON, XML) into URL
    and hostname references with provenance.
``miner``
    Fetches a bounded set of contextual resources through the pinned transport
    and keeps the evidence each resource produced.
``namespace`` / ``captive`` / ``evidence`` / ``graph`` / ``analytics``
    Classify local and non-public names, detect portal interception, score
    evidence, build relationship edges and compare repeated discoveries.

Nothing in this package executes downloaded code or fetches an arbitrary URL
merely because it appeared in a page.  Extraction produces evidence; any later
request still goes through the normal target validation and SSRF controls.
"""
from discovery.response_intel.extractor import extract_references, hosts_from_san
from discovery.response_intel.miner import mine_target

__all__ = ["extract_references", "hosts_from_san", "mine_target"]
