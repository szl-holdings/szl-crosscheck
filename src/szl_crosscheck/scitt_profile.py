# SPDX-License-Identifier: Apache-2.0
# © 2026 SZL Holdings · Stephen P. Lutar
"""SZL JSON profile of IETF SCITT AI-Agent Action Receipts for crosscheck runs.

This module implements a JSON profile of IETF
``draft-noa-scitt-ai-agent-receipt-01`` (AI-Agent Action Receipts, Aug 2026,
Standards Track) layered on the szl-crosscheck dual-receipt comparison. An
AI agent (the crosscheck) acts - it verifies two receipt chains and compares
their shared MEASURED lanes - and that action is expressed as a
SCITT-shaped claim set: issuer (``iss``), subject (``sub``), a unique action
identifier (``cti``), the action type, and the sealed content of the action.
The draft's COSE profile is not implemented here; this is a JSON profile
carrying the same claim roles, exactly like the estate AIR profile in
szl-evidence-core and the ci-witness profile in szl-ci-witness.

Deny-first verifier. Every claim the verifier accepts is listed in
ALLOWED_CLAIMS and every envelope key in ENVELOPE_KEYS. Anything outside an
allowlist fails closed with a SCITT_HOLD_* verdict. The comparison verdict
itself is allowlisted: a fabricated verdict string never passes. When the
full comparison report (and optionally both chains) are supplied, the
verifier recomputes the dual receipt digest, the verdict, both terminal
hashes and the chain linkage; an envelope whose claims disagree with the
report it claims to seal fails closed.

Honesty boundary: receipts remain UNSIGNED_HONEST. This module does not
sign, does not implement COSE/CBOR, is not a transparency service, and
never turns an accepted envelope into a statement that either harness,
machine, or measurement is trusted. Without the report and chains the
verifier can only check local shape and digests, and says so.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass
from typing import Any, Dict, Final, Tuple

from .crosscheck import canonical, verify_chain

SCHEMA: Final[str] = "szl.crosscheck-scitt/v1"
SCITT_PROFILE: Final[str] = "https://datatracker.ietf.org/doc/draft-noa-scitt-ai-agent-receipt/"
CANON_PROFILE: Final[str] = "szl.canon/v1"
UNSIGNED_HONEST: Final[str] = "UNSIGNED_HONEST"

VER_ACCEPT: Final[str] = "SCITT_ACCEPT_DETAILS_ONLY"
VER_HOLD: Final[str] = "SCITT_HOLD"

HOLD_SCHEMA_UNKNOWN: Final[str] = "SCITT_HOLD_SCHEMA_UNKNOWN"
HOLD_PROFILE_UNSUPPORTED: Final[str] = "SCITT_HOLD_PROFILE_UNSUPPORTED"
HOLD_UNKNOWN_ENVELOPE_KEY: Final[str] = "SCITT_HOLD_UNKNOWN_ENVELOPE_KEY"
HOLD_UNKNOWN_CLAIM: Final[str] = "SCITT_HOLD_UNKNOWN_CLAIM"
HOLD_ACTION_TYPE_UNKNOWN: Final[str] = "SCITT_HOLD_ACTION_TYPE_UNKNOWN"
HOLD_REQUIRED_FIELD_MISSING: Final[str] = "SCITT_HOLD_REQUIRED_FIELD_MISSING"
HOLD_NON_JSON_VALUE: Final[str] = "SCITT_HOLD_NON_JSON_VALUE"
HOLD_CREDENTIAL_IN_PAYLOAD: Final[str] = "SCITT_HOLD_CREDENTIAL_IN_PAYLOAD"
HOLD_VERDICT_UNKNOWN: Final[str] = "SCITT_HOLD_VERDICT_UNKNOWN"
HOLD_CROSSCHECK_SCHEMA_UNKNOWN: Final[str] = "SCITT_HOLD_CROSSCHECK_SCHEMA_UNKNOWN"
HOLD_TERMINAL_MALFORMED: Final[str] = "SCITT_HOLD_TERMINAL_MALFORMED"
HOLD_DIGEST_MISMATCH: Final[str] = "SCITT_HOLD_PAYLOAD_DIGEST_MISMATCH"
HOLD_CTI_MISMATCH: Final[str] = "SCITT_HOLD_CTI_MISMATCH"
HOLD_TIER_MISMATCH: Final[str] = "SCITT_HOLD_TIER_MISMATCH"
HOLD_SIGNATURE_UNEXPECTED: Final[str] = "SCITT_HOLD_SIGNATURE_UNEXPECTED"
HOLD_REPORT_MISMATCH: Final[str] = "SCITT_HOLD_REPORT_MISMATCH"
HOLD_CHAIN_MISMATCH: Final[str] = "SCITT_HOLD_CHAIN_MISMATCH"

# Envelope allowlist: exactly the keys build_scitt_receipt emits. Any other
# key fails closed with SCITT_HOLD_UNKNOWN_ENVELOPE_KEY.
ENVELOPE_KEYS: Final[Tuple[str, ...]] = (
    "schema",
    "scitt_profile",
    "action_type",
    "canonicalization",
    "algorithm",
    "claims",
    "evidence_sha256",
    "tier",
    "signature",
)

ACTION_TYPES: Final[Tuple[str, ...]] = (
    "crosscheck.comparison/v1",
)

VERDICTS: Final[Tuple[str, ...]] = (
    "CONSISTENT",
    "DIVERGENT",
    "INCOMPARABLE",
    "INVALID",
)

CROSSCHECK_SCHEMAS: Final[Tuple[str, ...]] = (
    "szl.crosscheck.v2",
    "szl.crosscheck.v3",
)

REQUIRED_CLAIMS: Final[Tuple[str, ...]] = (
    "iss",
    "sub",
    "cti",
    "crosscheck_schema",
    "verdict",
    "tolerance",
    "a_terminal",
    "b_terminal",
    "dual_receipt",
    "payload_sha256",
)
# Claim allowlist: exactly REQUIRED_CLAIMS. An injected unknown claim fails
# closed with SCITT_HOLD_UNKNOWN_CLAIM.
ALLOWED_CLAIMS: Final[Tuple[str, ...]] = REQUIRED_CLAIMS

# Credential fragments never allowed inside a receipt payload.
_CREDENTIAL_FRAGMENTS: Final[Tuple[str, ...]] = (
    "ghp_", "gho_", "ghu_", "ghs_", "github_pat_", "hf_", "sk-", "AKIA", "xoxb-", "Bearer ",
)

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class SCITTVerifyResult:
    """Local verification outcome; never a trust or appraisal result."""

    verdict: str
    reason: str
    details: Dict[str, Any]

    def ok(self) -> bool:
        return self.verdict == VER_ACCEPT


def _sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _json_safe(o: Any) -> bool:
    try:
        canonical(o)
    except (TypeError, ValueError):
        return False
    return True


def _scan_credentials(o: Any) -> str | None:
    """Return the first credential fragment found in any string value."""
    if isinstance(o, str):
        for frag in _CREDENTIAL_FRAGMENTS:
            if frag in o:
                return frag
    elif isinstance(o, dict):
        for v in o.values():
            found = _scan_credentials(v)
            if found:
                return found
    elif isinstance(o, (list, tuple)):
        for v in o:
            found = _scan_credentials(v)
            if found:
                return found
    return None


def _payload_projection(claims: Dict[str, Any]) -> Dict[str, Any]:
    """The claim subset covered by payload_sha256."""
    keys = ("a_terminal", "b_terminal", "crosscheck_schema", "dual_receipt",
            "sub", "tolerance", "verdict")
    return {k: claims[k] for k in keys if k in claims}


def _repo_of(report: Dict[str, Any], side: str) -> str:
    sources = report.get("sources", {}).get(side) or []
    if sources and isinstance(sources[0], dict) and sources[0].get("repository"):
        return str(sources[0]["repository"])
    return "unmeasured"


def _subject(report: Dict[str, Any]) -> str:
    return _repo_of(report, "a") + "+" + _repo_of(report, "b")


def dual_receipt_of(report: Dict[str, Any]) -> str:
    """Recompute the report's dual receipt exactly as crosscheck seals it."""
    body = {k: v for k, v in report.items() if k != "dual_receipt"}
    return _sha256_hex(canonical(body))


def build_scitt_receipt(report: Dict[str, Any]) -> Dict[str, Any]:
    """Project one crosscheck comparison report into a SCITT-shaped receipt."""
    for key in ("schema", "verdict", "tolerance", "a_terminal", "b_terminal",
                "dual_receipt"):
        if key not in report:
            raise ValueError(f"report is missing required field {key!r}")
    if report["schema"] not in CROSSCHECK_SCHEMAS:
        raise ValueError(f"unsupported crosscheck schema {report['schema']!r}")
    if report["verdict"] not in VERDICTS:
        raise ValueError(f"unknown comparison verdict {report['verdict']!r}")
    tol = report["tolerance"]
    if type(tol) not in (int, float) or isinstance(tol, bool) or not math.isfinite(tol) or tol < 0:
        raise ValueError("tolerance must be finite and nonnegative")
    for key in ("a_terminal", "b_terminal", "dual_receipt"):
        if not isinstance(report[key], str) or not _HEX64.match(report[key]):
            raise ValueError(f"report.{key} must be a 64-hex string")
    claims: Dict[str, Any] = {
        "iss": "szl-crosscheck",
        "sub": _subject(report),
        "crosscheck_schema": report["schema"],
        "verdict": report["verdict"],
        "tolerance": report["tolerance"],
        "a_terminal": report["a_terminal"],
        "b_terminal": report["b_terminal"],
        "dual_receipt": report["dual_receipt"],
    }
    claims["cti"] = (f"{claims['sub']}#a={claims['a_terminal'][:16]}"
                     f"#b={claims['b_terminal'][:16]}")
    if not _json_safe(claims):
        raise ValueError("claims contain a non-JSON value")
    leak = _scan_credentials(claims)
    if leak:
        raise ValueError(f"credential fragment {leak!r} refused in receipt claims")
    claims["payload_sha256"] = _sha256_hex(canonical(_payload_projection(claims)))
    envelope: Dict[str, Any] = {
        "schema": SCHEMA,
        "scitt_profile": SCITT_PROFILE,
        "action_type": ACTION_TYPES[0],
        "canonicalization": CANON_PROFILE,
        "algorithm": "sha256",
        "claims": claims,
        "evidence_sha256": "sha256:" + _sha256_hex(canonical(claims)),
        "tier": UNSIGNED_HONEST,
        "signature": None,
    }
    return envelope


def verify_scitt_receipt(
    envelope: object,
    *,
    report: Dict[str, Any] | None = None,
    chains: Tuple[Any, Any] | None = None,
    strict_envelope: bool = True,
) -> SCITTVerifyResult:
    """Deny-first local verification of a SCITT-shaped crosscheck receipt.

    ``report`` and ``chains`` are optional linkage evidence: when supplied,
    the dual receipt digest, verdict, terminals and chain linkage are all
    recomputed and any disagreement fails closed. Without them the verdict
    is local shape-and-digest only, never an attestation of either harness.
    """
    def hold(reason: str) -> SCITTVerifyResult:
        return SCITTVerifyResult(VER_HOLD, reason, {})

    if not isinstance(envelope, dict):
        return hold(HOLD_SCHEMA_UNKNOWN)
    if envelope.get("schema") != SCHEMA:
        return hold(HOLD_SCHEMA_UNKNOWN)
    if strict_envelope:
        unknown = sorted(set(envelope) - set(ENVELOPE_KEYS))
        if unknown:
            return hold(HOLD_UNKNOWN_ENVELOPE_KEY)
    if envelope.get("scitt_profile") != SCITT_PROFILE:
        return hold(HOLD_PROFILE_UNSUPPORTED)
    if envelope.get("action_type") not in ACTION_TYPES:
        return hold(HOLD_ACTION_TYPE_UNKNOWN)
    if envelope.get("tier") != UNSIGNED_HONEST:
        return hold(HOLD_TIER_MISMATCH)
    if envelope.get("signature") is not None:
        return hold(HOLD_SIGNATURE_UNEXPECTED)

    claims = envelope.get("claims")
    if not isinstance(claims, dict):
        return hold(HOLD_REQUIRED_FIELD_MISSING)
    unknown = sorted(set(claims) - set(ALLOWED_CLAIMS))
    if unknown:
        return hold(HOLD_UNKNOWN_CLAIM)
    missing = [k for k in REQUIRED_CLAIMS if k not in claims]
    if missing:
        return hold(HOLD_REQUIRED_FIELD_MISSING)
    if not _json_safe(claims):
        return hold(HOLD_NON_JSON_VALUE)
    for key in ("iss", "sub", "cti", "crosscheck_schema", "verdict",
                "a_terminal", "b_terminal"):
        if not isinstance(claims[key], str) or not claims[key]:
            return hold(HOLD_NON_JSON_VALUE)
    if claims["crosscheck_schema"] not in CROSSCHECK_SCHEMAS:
        return hold(HOLD_CROSSCHECK_SCHEMA_UNKNOWN)
    if claims["verdict"] not in VERDICTS:
        return hold(HOLD_VERDICT_UNKNOWN)
    for key in ("a_terminal", "b_terminal", "dual_receipt"):
        if not _HEX64.match(claims[key]):
            return hold(HOLD_TERMINAL_MALFORMED)
    tol = claims["tolerance"]
    if type(tol) not in (int, float) or isinstance(tol, bool) or not math.isfinite(tol) or tol < 0:
        return hold(HOLD_NON_JSON_VALUE)
    leak = _scan_credentials(claims)
    if leak:
        return hold(HOLD_CREDENTIAL_IN_PAYLOAD)

    if claims["payload_sha256"] != _sha256_hex(canonical(_payload_projection(claims))):
        return hold(HOLD_DIGEST_MISMATCH)
    expected_cti = (f"{claims['sub']}#a={claims['a_terminal'][:16]}"
                    f"#b={claims['b_terminal'][:16]}")
    if claims["cti"] != expected_cti:
        return hold(HOLD_CTI_MISMATCH)
    if envelope.get("evidence_sha256") != "sha256:" + _sha256_hex(canonical(claims)):
        return hold(HOLD_DIGEST_MISMATCH)

    if report is not None:
        if not isinstance(report, dict):
            return hold(HOLD_REPORT_MISMATCH)
        if dual_receipt_of(report) != claims["dual_receipt"]:
            return hold(HOLD_REPORT_MISMATCH)
        if report.get("verdict") != claims["verdict"]:
            return hold(HOLD_REPORT_MISMATCH)
        if report.get("schema") != claims["crosscheck_schema"]:
            return hold(HOLD_REPORT_MISMATCH)
        if str(report.get("a_terminal")) != claims["a_terminal"]:
            return hold(HOLD_REPORT_MISMATCH)
        if str(report.get("b_terminal")) != claims["b_terminal"]:
            return hold(HOLD_REPORT_MISMATCH)

    if chains is not None:
        chain_a, chain_b = chains
        ok_a, terminal_a = verify_chain(chain_a)
        ok_b, terminal_b = verify_chain(chain_b)
        if not ok_a or not ok_b:
            return hold(HOLD_CHAIN_MISMATCH)
        if terminal_a != claims["a_terminal"] or terminal_b != claims["b_terminal"]:
            return hold(HOLD_CHAIN_MISMATCH)

    return SCITTVerifyResult(VER_ACCEPT, "local shape and digests recomputed", {
        "cti": claims["cti"],
        "verdict": claims["verdict"],
        "action_type": envelope["action_type"],
        "linkage": "report" + ("+chains" if chains is not None else "") if report is not None else "envelope-only",
        "tier": UNSIGNED_HONEST,
    })


def run_conformance() -> Dict[str, Any]:
    """Sealed negative-conformance run: every mutated receipt class must fail closed.

    Wall-clock-free: the receipt carries a digest of the case table only.
    """
    from .crosscheck import GENESIS, crosscheck

    context = {
        "machine": {"identity": "fixture", "cpu": "fixture", "os": "fixture", "python": "3.12"},
        "dataset_revision": "fixture-v1", "model_revision": "fixture-bm25",
        "parameters": {"top_k": 10},
        "input_hashes": {k: "a" * 64 for k in ("corpus", "queries", "qrels")},
        "source": {"repository": "fixture-a", "commit": "b" * 40},
    }

    def make_chain(harness, lanes):
        import hashlib
        results = [{"lane": lane, "state": "MEASURED", "metrics": metrics}
                   for lane, metrics in lanes.items()]
        r = {"harness": harness, "context": context, "results": results}
        payload = dict(r)
        r["prev_hash"] = GENESIS
        r["chain_hash"] = hashlib.sha256((GENESIS + canonical(payload)).encode()).hexdigest()
        return [r]

    chain_a = make_chain("stdlib-bench", {"bm25": {"ndcg10": 0.42, "mrr": 0.38}})
    chain_b = make_chain("fastapi-plane", {"bm25": {"ndcg10": 0.4201, "mrr": 0.3799}})
    report = crosscheck(chain_a, chain_b)
    good = build_scitt_receipt(report)

    def mutated(fn):
        import copy
        env = copy.deepcopy(good)
        return fn(env)

    cases = [
        ("schema-unknown", lambda e: {**e, "schema": "other/v9"}, HOLD_SCHEMA_UNKNOWN),
        ("profile-unsupported", lambda e: {**e, "scitt_profile": "https://example.invalid/x"}, HOLD_PROFILE_UNSUPPORTED),
        ("action-type-unknown", lambda e: {**e, "action_type": "crosscheck.other/v1"}, HOLD_ACTION_TYPE_UNKNOWN),
        ("envelope-key-unknown", lambda e: {**e, "extra_key": 1}, HOLD_UNKNOWN_ENVELOPE_KEY),
        ("claim-unknown", lambda e: {**e, "claims": {**e["claims"], "x_new_claim": "1"}}, HOLD_UNKNOWN_CLAIM),
        ("claim-missing", lambda e: {**e, "claims": {k: v for k, v in e["claims"].items() if k != "verdict"}}, HOLD_REQUIRED_FIELD_MISSING),
        ("non-json-value", lambda e: {**e, "claims": {**e["claims"], "tolerance": float("nan")}}, HOLD_NON_JSON_VALUE),
        ("credential-in-payload", lambda e: {**e, "claims": {**e["claims"], "sub": "ghp_leak+x"}}, HOLD_CREDENTIAL_IN_PAYLOAD),
        ("verdict-fabricated", lambda e: {**e, "claims": {**e["claims"], "verdict": "GREEN"}}, HOLD_VERDICT_UNKNOWN),
        ("crosscheck-schema-unknown", lambda e: {**e, "claims": {**e["claims"], "crosscheck_schema": "szl.crosscheck.v9"}}, HOLD_CROSSCHECK_SCHEMA_UNKNOWN),
        ("terminal-malformed", lambda e: {**e, "claims": {**e["claims"], "a_terminal": "zz" * 32}}, HOLD_TERMINAL_MALFORMED),
        ("payload-digest-mismatch", lambda e: {**e, "claims": {**e["claims"], "tolerance": 0.5}}, HOLD_DIGEST_MISMATCH),
        ("cti-mismatch", lambda e: {**e, "claims": {**e["claims"], "cti": "other#x"}}, HOLD_CTI_MISMATCH),
        ("tier-fabricated", lambda e: {**e, "tier": "ED25519_OPAQUE"}, HOLD_TIER_MISMATCH),
        ("signature-unexpected", lambda e: {**e, "signature": {"alg": "fake"}}, HOLD_SIGNATURE_UNEXPECTED),
    ]

    rows = []
    all_rejected = True
    for name, fn, expected in cases:
        env = mutated(fn)
        res = verify_scitt_receipt(env, report=report, chains=(chain_a, chain_b))
        rejected = res.verdict == VER_HOLD and res.reason == expected
        all_rejected = all_rejected and rejected
        rows.append(f"{name}:{res.reason}:{'REJECTED' if rejected else 'LEAKED'}")

    # Tamper-and-rehash: flip the verdict claim, repair BOTH local digests
    # (payload_sha256 and evidence_sha256); the report linkage must still
    # fail closed. Local self-consistency must never be enough.
    import copy
    evil = copy.deepcopy(good)
    evil["claims"]["verdict"] = "DIVERGENT"
    evil["claims"]["payload_sha256"] = _sha256_hex(canonical(_payload_projection(evil["claims"])))
    evil["evidence_sha256"] = "sha256:" + _sha256_hex(canonical(evil["claims"]))
    res = verify_scitt_receipt(evil, report=report)
    rejected = res.reason == HOLD_REPORT_MISMATCH
    all_rejected = all_rejected and rejected
    rows.append(f"tamper-and-rehash:{res.reason}:{'REJECTED' if rejected else 'LEAKED'}")

    # Tampered report: a forged report body must fail the dual-receipt seal.
    forged = copy.deepcopy(report)
    forged["verdict"] = "DIVERGENT"
    res = verify_scitt_receipt(good, report=forged)
    rejected = res.reason == HOLD_REPORT_MISMATCH
    all_rejected = all_rejected and rejected
    rows.append(f"report-forged:{res.reason}:{'REJECTED' if rejected else 'LEAKED'}")

    # Tampered chain: a mutated chain must fail the terminal linkage.
    bad_chain = copy.deepcopy(chain_b)
    bad_chain[0]["results"][0]["metrics"]["ndcg10"] = 0.99
    res = verify_scitt_receipt(good, chains=(chain_a, bad_chain))
    rejected = res.reason == HOLD_CHAIN_MISMATCH
    all_rejected = all_rejected and rejected
    rows.append(f"chain-tampered:{res.reason}:{'REJECTED' if rejected else 'LEAKED'}")

    # The unmutated envelope must verify with full linkage.
    good_ok = verify_scitt_receipt(good, report=report, chains=(chain_a, chain_b)).ok()
    rows.append(f"unmutated:{'OK' if good_ok else 'LEAKED'}:{'ACCEPTED' if good_ok else 'REJECTED'}")
    digest = _sha256_hex("\n".join(rows))
    return {
        "schema": "szl.crosscheck-scitt-conformance/v1",
        "scitt_profile": SCITT_PROFILE,
        "mutation_cases": len(cases) + 3,
        "all_mutations_rejected": all_rejected,
        "unmutated_accepted": good_ok,
        "digest": digest,
        "wall_clock_free": True,
        "payload_note": "digest-sealed; no raw envelope carried",
    }
