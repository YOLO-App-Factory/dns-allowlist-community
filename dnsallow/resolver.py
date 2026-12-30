"""Turn an untrusted upstream response into an answer in which every name is approved
(or, in learning mode, observed without enforcing saved policy, or, in blocklist mode,
checked only against deny rules and rebinding safeguards).

The answer is rebuilt record by record. Anything not positively recognised as part of
the alias chain from the question to its final records makes the whole answer fail.
"""

from __future__ import annotations

import dns.message
import dns.rcode
import dns.rdataclass
import dns.rdatatype as T
import dns.rrset
from dns.rdtypes.svcbbase import ParamKey

from . import names

SUPPORTED_TYPES = frozenset(
    {T.A, T.AAAA, T.CNAME, T.HTTPS, T.SVCB, T.MX, T.TXT, T.SRV, T.CAA, T.NS, T.SOA, T.PTR}
)
MAX_CHAIN = 8
MAX_RECORDS = 200
# Address hints and discovery parameters (e.g. dohpath) are removed: addresses must come
# from A/AAAA lookups that pass policy themselves.
SAFE_PARAMS = frozenset({ParamKey.MANDATORY, ParamKey.ALPN, ParamKey.NO_DEFAULT_ALPN, ParamKey.PORT, ParamKey.ECH})


class Blocked(Exception):
    def __init__(self, reason: str, unknown: tuple[str, ...] = ()):
        super().__init__(reason)
        self.reason = reason
        self.unknown = unknown


def _clean_service(rdata):
    if rdata.priority == 0:
        return rdata.replace(params={})
    mandatory = rdata.params.get(ParamKey.MANDATORY)
    if mandatory and any(k not in SAFE_PARAMS for k in mandatory.keys):
        raise Blocked("Service record requires an unsupported parameter")
    return rdata.replace(params={k: v for k, v in rdata.params.items() if k in SAFE_PARAMS})


def build_answer(qname: str, qtype: int, response: dns.message.Message, evaluate, max_ttl: int,
                 learnable=None, observe=False):
    """Return (verified RRsets, unapproved names let through, denied names observed) or raise Blocked.

    `response` must be parsed one RR per RRset. `learnable` is given in learning or blocklist mode:
    it says whether a public alias target without an allow may pass. `observe` is learning mode:
    saved allow/deny rules are recorded as would-block decisions and do not stop the answer.
    Structural checks still apply, and an unapproved internal alias target is still refused as a
    rebinding safeguard.
    """
    verdict = evaluate(qname)
    if verdict.scope == "built-in" or (
            not observe and (verdict.action == "deny" or (verdict.action != "allow" and learnable is None))):
        raise Blocked("Policy changed while resolving")
    if len(response.answer) > MAX_RECORDS:
        raise Blocked("Too many records in the answer")

    records: dict[tuple[str, int], list] = {}
    for rrset in response.answer:
        if rrset.rdtype == T.RRSIG:
            continue
        if rrset.rdtype == T.DNAME:
            raise Blocked("DNAME redirection is not supported")
        owner = names.key(rrset.name)
        if owner is None or rrset.rdclass != dns.rdataclass.IN:
            raise Blocked("Unverifiable record in the answer")
        records.setdefault((owner, rrset.rdtype), []).append(rrset)

    denied: list[str] = []
    unknown: list[str] = []
    learned: list[str] = []
    observed: list[str] = []

    def check(target: str):
        verdict = evaluate(target)
        if verdict.scope == "built-in" or (verdict.action == "deny" and not observe):
            if target not in denied:
                denied.append(target)
            return
        if verdict.action == "deny":
            if target not in observed:
                observed.append(target)
            # An internal alias still needs an allow; a saved deny does not lift that safeguard.
            if not (learnable and learnable(target)) and target not in unknown:
                unknown.append(target)
            return
        if verdict.action != "allow":
            bucket = learned if learnable and learnable(target) else unknown
            if target not in bucket:
                bucket.append(target)

    def target_key(name) -> str:
        value = names.key(name)
        if value is None:
            raise Blocked("Alias target is not a valid hostname")
        return value

    answer = []

    def emit(rrsets, rdatas):
        ttl = min(max_ttl, *(r.ttl for r in rrsets))
        answer.append(dns.rrset.from_rdata_list(rrsets[0].name, ttl, rdatas))

    current, seen = qname, {qname}
    while cname := records.pop((current, T.CNAME), None):
        if len(cname) != 1 or any(owner == current for owner, _ in records):
            raise Blocked("Conflicting alias records")
        target = target_key(cname[0][0].target)
        if target in seen:
            raise Blocked("Alias loop")
        if len(seen) > MAX_CHAIN:
            raise Blocked("Alias chain is too long")
        seen.add(target)
        check(target)
        emit(cname, [cname[0][0]])
        if qtype == T.CNAME:
            break
        current = target

    final = records.pop((current, qtype), None)
    if records:
        raise Blocked("Answer contains records outside the alias chain")
    if final:
        if response.rcode() != dns.rcode.NOERROR:
            raise Blocked("Contradictory upstream answer")
        rdatas = [r[0] for r in final]
        if qtype in (T.HTTPS, T.SVCB):
            for rdata in rdatas:
                if rdata.target != dns.name.root:
                    target = target_key(rdata.target)
                    if target != current:
                        check(target)
            rdatas = [_clean_service(r) for r in rdatas]
        emit(final, rdatas)

    if denied:
        raise Blocked(f"Alias target {denied[0]} is denied", (*unknown, *learned))
    if unknown:
        raise Blocked(f"Alias target {unknown[0]} needs review", (*unknown, *learned, *observed))
    return answer, learned, observed
