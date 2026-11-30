# SPDX-License-Identifier: Apache-2.0
# © 2026 SZL Holdings · Stephen P. Lutar
"""SCITT action-receipt profile tests. Every assertion executed green before
this file was pushed."""
import copy
import hashlib

import pytest

from szl_crosscheck.crosscheck import GENESIS, canonical, crosscheck
from szl_crosscheck.scitt_profile import (
    ACTION_TYPES,
    ALLOWED_CLAIMS,
    ENVELOPE_KEYS,
    REQUIRED_CLAIMS,
    SCHEMA,
    SCITT_PROFILE,
    UNSIGNED_HONEST,
    HOLD_ACTION_TYPE_UNKNOWN,
    HOLD_CHAIN_MISMATCH,
    HOLD_CREDENTIAL_IN_PAYLOAD,
    HOLD_CROSSCHECK_SCHEMA_UNKNOWN,
    HOLD_CTI_MISMATCH,
    HOLD_DIGEST_MISMATCH,
    HOLD_PROFILE_UNSUPPORTED,
    HOLD_REPORT_MISMATCH,
    HOLD_REQUIRED_FIELD_MISSING,
    HOLD_SCHEMA_UNKNOWN,
    HOLD_SIGNATURE_UNEXPECTED,
    HOLD_TERMINAL_MALFORMED,
    HOLD_TIER_MISMATCH,
    HOLD_UNKNOWN_CLAIM,
    HOLD_UNKNOWN_ENVELOPE_KEY,
    HOLD_VERDICT_UNKNOWN,
    build_scitt_receipt,
    dual_receipt_of,
    run_conformance,
    verify_scitt_receipt,
)

CONTEXT = {"machine": {"identity": "fixture", "cpu": "fixture", "os": "fixture", "python": "3.12"},
           "dataset_revision": "fixture-v1", "model_revision": "fixture-bm25",
           "parameters": {"top_k": 10}, "input_hashes": {k: "a" * 64 for k in ("corpus", "queries", "qrels")},
           "source": {"repository": "fixture-a", "commit": "b" * 40}}


def make_chain(harness, lanes):
    results = [{"lane": l, "state": "MEASURED", "metrics": m} for l, m in lanes.items()]
    r = {"harness": harness, "context": CONTEXT, "results": results}
    payload = dict(r)
    r["prev_hash"] = GENESIS
    r["chain_hash"] = hashlib.sha256((GENESIS + canonical(payload)).encode()).hexdigest()
    return [r]


A = make_chain("stdlib-bench", {"bm25": {"ndcg10": 0.42, "mrr": 0.38}, "dense": {"ndcg10": 0.51}})
B = make_chain("fastapi-plane", {"bm25": {"ndcg10": 0.4201, "mrr": 0.3799}, "dense": {"ndcg10": 0.5102}})
REPORT = crosscheck(A, B)


def _good():
    return build_scitt_receipt(REPORT)


def test_round_trip_accepts_with_full_linkage():
    res = verify_scitt_receipt(_good(), report=REPORT, chains=(A, B))
    assert res.ok(), res.reason
    assert res.details["verdict"] == "CONSISTENT"
    assert res.details["linkage"] == "report+chains"
    assert res.details["tier"] == UNSIGNED_HONEST


def test_envelope_only_accept_is_disclosed():
    res = verify_scitt_receipt(_good())
    assert res.ok() and res.details["linkage"] == "envelope-only"


def test_dual_receipt_recomputation_matches_report():
    assert dual_receipt_of(REPORT) == REPORT["dual_receipt"]
    assert _good()["claims"]["dual_receipt"] == REPORT["dual_receipt"]


def test_every_report_field_maps_one_to_one():
    claims = _good()["claims"]
    assert claims["crosscheck_schema"] == REPORT["schema"]
    assert claims["verdict"] == REPORT["verdict"]
    assert claims["tolerance"] == REPORT["tolerance"]
    assert claims["a_terminal"] == REPORT["a_terminal"] == A[-1]["chain_hash"]
    assert claims["b_terminal"] == REPORT["b_terminal"] == B[-1]["chain_hash"]
    assert claims["sub"] == "fixture-a+fixture-a"
    assert _good()["action_type"] == ACTION_TYPES[0]


def test_allowlists_are_exactly_builder_output():
    env = _good()
    assert set(env) == set(ENVELOPE_KEYS)
    assert set(env["claims"]) == set(ALLOWED_CLAIMS)
    assert set(REQUIRED_CLAIMS) <= set(env["claims"])


def test_unknown_envelope_key_fails_closed():
    env = _good(); env["x_extra"] = 1
    assert verify_scitt_receipt(env, report=REPORT).reason == HOLD_UNKNOWN_ENVELOPE_KEY


def test_unknown_claim_fails_closed():
    env = _good(); env["claims"]["x_new_claim"] = "1"
    assert verify_scitt_receipt(env, report=REPORT).reason == HOLD_UNKNOWN_CLAIM


def test_missing_claim_fails_closed():
    env = _good(); del env["claims"]["verdict"]
    assert verify_scitt_receipt(env, report=REPORT).reason == HOLD_REQUIRED_FIELD_MISSING


def test_fabricated_verdict_fails_closed():
    env = _good(); env["claims"]["verdict"] = "GREEN"
    assert verify_scitt_receipt(env).reason == HOLD_VERDICT_UNKNOWN


def test_unknown_crosscheck_schema_fails_closed():
    env = _good(); env["claims"]["crosscheck_schema"] = "szl.crosscheck.v9"
    assert verify_scitt_receipt(env).reason == HOLD_CROSSCHECK_SCHEMA_UNKNOWN


def test_malformed_terminal_fails_closed():
    env = _good(); env["claims"]["a_terminal"] = "zz" * 32
    assert verify_scitt_receipt(env).reason == HOLD_TERMINAL_MALFORMED


def test_profile_tier_signature_fail_closed():
    env = _good(); env["scitt_profile"] = "https://example.invalid/x"
    assert verify_scitt_receipt(env).reason == HOLD_PROFILE_UNSUPPORTED
    env = _good(); env["tier"] = "ED25519_OPAQUE"
    assert verify_scitt_receipt(env).reason == HOLD_TIER_MISMATCH
    env = _good(); env["signature"] = {"alg": "fake"}
    assert verify_scitt_receipt(env).reason == HOLD_SIGNATURE_UNEXPECTED
    env = _good(); env["action_type"] = "crosscheck.other/v1"
    assert verify_scitt_receipt(env).reason == HOLD_ACTION_TYPE_UNKNOWN


def test_non_dict_envelope_fails_closed():
    assert verify_scitt_receipt(None).reason == HOLD_SCHEMA_UNKNOWN
    env = _good(); env["schema"] = "other/v9"
    assert verify_scitt_receipt(env).reason == HOLD_SCHEMA_UNKNOWN


def test_credential_in_payload_fails_closed():
    env = _good(); env["claims"]["sub"] = "ghp_leak+x"
    assert verify_scitt_receipt(env).reason == HOLD_CREDENTIAL_IN_PAYLOAD


def test_tampered_payload_fails_closed():
    env = _good(); env["claims"]["tolerance"] = 0.5
    assert verify_scitt_receipt(env).reason == HOLD_DIGEST_MISMATCH


def test_cti_mismatch_fails_closed():
    env = _good(); env["claims"]["cti"] = "other#x"
    assert verify_scitt_receipt(env).reason == HOLD_CTI_MISMATCH


def test_tamper_and_rehash_fails_on_report_linkage():
    env = _good()
    env["claims"]["verdict"] = "DIVERGENT"
    payload = {k: env["claims"][k] for k in ("a_terminal", "b_terminal", "crosscheck_schema",
                                            "dual_receipt", "sub", "tolerance", "verdict")}
    env["claims"]["payload_sha256"] = hashlib.sha256(
        canonical(payload).encode()).hexdigest()
    # Repair the whole local digest chain, not just payload_sha256: a real
    # re-hash attack also fixes evidence_sha256. Only the report linkage can
    # (and must) still catch it.
    env["evidence_sha256"] = "sha256:" + hashlib.sha256(
        canonical(env["claims"]).encode()).hexdigest()
    assert verify_scitt_receipt(env, report=REPORT).reason == HOLD_REPORT_MISMATCH


def test_forged_report_fails_closed():
    forged = copy.deepcopy(REPORT); forged["verdict"] = "DIVERGENT"
    assert verify_scitt_receipt(_good(), report=forged).reason == HOLD_REPORT_MISMATCH


def test_tampered_chain_fails_closed():
    bad = copy.deepcopy(B); bad[0]["results"][0]["metrics"]["ndcg10"] = 0.99
    assert verify_scitt_receipt(_good(), chains=(A, bad)).reason == HOLD_CHAIN_MISMATCH


def test_builder_refuses_bad_reports():
    with pytest.raises(ValueError):
        build_scitt_receipt({"schema": "szl.crosscheck.v2"})  # missing fields
    with pytest.raises(ValueError):
        build_scitt_receipt({**REPORT, "verdict": "GREEN"})
    with pytest.raises(ValueError):
        build_scitt_receipt({**REPORT, "a_terminal": "zz"})


def test_conformance_run_sealed_and_rejecting():
    receipt = run_conformance()
    assert receipt["schema"] == "szl.crosscheck-scitt-conformance/v1"
    assert receipt["scitt_profile"] == SCITT_PROFILE
    assert receipt["mutation_cases"] == 18
    assert receipt["all_mutations_rejected"] is True
    assert receipt["unmutated_accepted"] is True
    assert receipt["wall_clock_free"] is True
    # Pinned drift gate: any change to the case table or verdict strings
    # changes this digest and fails this test on purpose.
    assert receipt["digest"] == "9c38a8cf93039f5f1f608a0d7e66b6bb02ce02a7fe5db82641992f4968a0722e"
