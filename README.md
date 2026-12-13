# szl-crosscheck

<!-- szl:header v1 -->
<!-- Native identity: szl-brand@4309f6fce89179331b0b3ed8c99494e76c5be256; Orbit v2 icon. -->
<p>
  <a href="https://github.com/szl-holdings">
    <img src="https://raw.githubusercontent.com/szl-holdings/szl-brand/4309f6fce89179331b0b3ed8c99494e76c5be256/kit/logos/orbit-v2/suite/szl-icon-32.svg" alt="SZL Holdings — Orbit v2" width="32" height="32" />
  </a>
</p>

**Control before action. Evidence after.**

[Product](https://a-11-oy.com) · [Proof](https://a11oy.net) · [GitHub organization](https://github.com/szl-holdings)
<!-- /szl:header -->

[![PyPI](https://img.shields.io/pypi/v/szl-crosscheck)](https://pypi.org/project/szl-crosscheck/) [![Python](https://img.shields.io/pypi/pyversions/szl-crosscheck)](https://pypi.org/project/szl-crosscheck/) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/szl-holdings/szl-crosscheck/badge)](https://scorecard.dev/viewer/?uri=github.com/szl-holdings/szl-crosscheck)

Two independent implementations of the same measurement disagree quietly more
often than teams admit. This package ends that: feed it the receipt chains from
**both** harnesses and get one verdict — `CONSISTENT`, `DIVERGENT` (with the
metric and max relative delta named), `INCOMPARABLE` (no shared MEASURED lanes),
or `INVALID` (a chain failed verification — fail closed).

Built to settle the duplicated bench layer in this org: the stdlib repos
(`szl-retrieval-bench`, `szl-engine-bench`, `szl-quant-bench`) and the FastAPI
planes (`retrieval-bench`, `frontier-bench`, `quant-curve`). Their receipt
formats differ: the retrieval HTTP runner returns an **unchained** RunReceipt,
while the stdlib runner uses a `self_hash` chain. Explicit adapters preserve
these native records inside an adapter-owned integrity envelope. This does
not claim that the HTTP service emitted a chain or attested the caller's context.

## Scope and data boundary

The package verifies and compares receipt chains from both harnesses; it never re-measures. Native records are preserved inside an adapter-owned integrity envelope, without claiming that the HTTP service emitted a chain or attested the caller's context. Whether the repository is non-clinical or has a patient-data or PHI policy is UNKNOWN because the excerpt does not state one.

## Doctrine

- Both chains verify before anything is compared. Tampering voids the run.
- Measured results require matching machine identity, CPU, OS, Python version,
  dataset/model revision, parameters, and corpus/query/qrels hashes. Source
  repository commits are recorded separately so independent implementations
  can differ. These fields are declared evidence, not hardware attestation.
- Only shared MEASURED lanes with shared metric keys are compared.
- Divergence is always named: lane, metric, max relative delta.
- The dual receipt commits to both terminal hashes and every lane verdict —
  same chains, same tolerance, same receipt, any machine.

## Usage

```bash
pip install -e . pytest && python -m pytest tests/ -q
```

```python
import json
from szl_crosscheck import crosscheck

a = json.loads(open("evidence/2026-09-05/crosscheck-stdlib-chain-20260905.json").read())
b = json.loads(open("evidence/2026-09-05/crosscheck-fastapi-chain-20260905.json").read())
print(crosscheck(a, b, rel_tol=0.01)["verdict"])
```

## Scope

Python 3.11+, standard library only. Never re-measures; verifies and compares
what the harnesses already receipted. Numbers from different hardware remain
incomparable by design.

When either measurement is an integer, the comparator preserves its exact
value through subtraction and relative normalization before rounding the
reported delta to a float. Distinct counts above the float exact-integer range
therefore remain distinguishable at zero tolerance, including mixed integer /
float inputs. Existing floating-only calculations and recorded SciFact receipt
bytes are unchanged. Tolerance decisions still use the reported floating delta;
this is not an arbitrary-precision receipt format. Existing numeric admission
and the small-value scale floor remain unchanged.

## Frozen full-population comparisons

The default API intentionally compares shared measured lanes and metric keys.
It cannot establish that omitted measurements were checked. Existing v2 report
bytes, historical evidence and the default behavior remain unchanged.

For an exact eligible population frozen **before** obtaining the two result sets,
supply the new keyword-only `required_metrics` argument:

```python
report = crosscheck(chain_a, chain_b, rel_tol=0.01, required_metrics={
    "bm25": ["ndcg@10", "recall@10"],
})
```

This opt-in returns `szl.crosscheck.v3`, with an integrity-bound
`szl.crosscheck-population/v1` record. Both sides must contain exactly the frozen
case-sensitive `(lane, metric)` identities as **MEASURED** entries. Counts alone
are insufficient. Missing and unexpected identities are listed separately for
each side; the full non-compared producer records remain in the input chains.
An explicit empty policy is `INCOMPARABLE`, not vacuous success. A nonempty lane
needs a nonempty unique list of metric names. Policy limits are 256 lanes, 4096
lane/metric pairs and 256 characters per trimmed name; malformed policy is
`INVALID`. These are implementation bounds, not a scientific sufficiency rule.

`population.complete` states only exact measured-identity coverage.
`population.comparison_complete` additionally requires compatible recorded
contexts and comparison of every expected pair. Removing a required measurement
from either side therefore cannot yield full-population `CONSISTENT` even when
the remaining shared subset agrees. A discrepancy in a present required metric
remains `DIVERGENT` while incomplete coverage stays explicit. An unexpected,
unrequested metric is reported as a population mismatch, not used to invent a
divergence among requested measurements. Signature/chain failures remain
`INVALID`; incomparable contexts never become complete comparisons.

The normalized expectation, its SHA-256, coverage observations and verdict are
all committed into the existing dual-report digest. Ordering the same metric
list differently does not change policy identity. This does **not** prove the
caller preregistered the population: policy and producer context remain
caller-declared, hashes are not signatures, and equal comparisons do not prove
accuracy, source independence or trusted execution. In v3,
`execution_authorized` is always false. Do not derive the required set from the
intersection being tested or pool v2 shared-only and v3 full-population claims.

The existing native BM25 adapters feed this mode without a new receipt format
or publisher. Source tests exercise all 256 pairs of subsets of a four-measurement
fixture against an independent test-owned set-equality oracle. That is one
exhaustive synthetic test family, not 256 independent real experiments.

## Experimental paired agent-harness evolution review (source-only)

`szl_crosscheck.harness_evolution.review_harness_pair(evidence)` is an **opt-in**
stdlib-only arithmetic gate for Kimi and other existing source-owned harness
improvement proposals. It consumes exactly paired baseline/candidate outcomes
with declared immutable model/harness/evaluator/task revisions, distinct
proposer/evaluator identity digests, a frozen policy, token/tool limits, at
least 30 heldout task pairs and five prior-capability regression cases.

It rejects missing or duplicate case IDs, non-boolean outcomes, budget
overruns, newly failed prior tasks, insufficient paired net gains, and
non-significant one-sided exact paired discordance tests adjusted for the
declared number of attempted candidate patches. Token ratio budgets apply
**separately** to heldout and prior-regression groups; cheap regression tests
cannot hide an expensive heldout candidate.

Even its positive `SOURCE_CANDIDATE_FOR_OWNER_REVIEW` result is **never**
signature verification, source provenance, heldout validity, runtime health,
training completion or deploy authorization. All authorization flags are
always false; it only checks claimed input arithmetic. See
[the source and ownership contract](docs/KIMI_HARNESS_EVOLUTION_REVIEW.md)
and synthetic `tests/test_harness_evolution.py`. No additional Kimi process,
secret access, mutable evaluator or scheduled watcher is introduced.

## Source-to-runtime release claim graph (non-authorizing)

`szl_crosscheck.runtime_claim_graph.review_release_graph` compares a bounded,
acyclic set of caller-declared GitHub source, CI, image, provider, training,
backup, evaluation, serving and publication fingerprints. It includes two
separate required populations: `edge_service` (six stages) and `served_model`
(nine stages). Missing stages, mismatched source/image hashes, skipped mandatory
CI, incomplete provider instance identity, stale runtime observations,
unverified optimizer state, backup drift, failed negative evaluation controls,
and missing serving/rights evidence, unsafe replay after uncertain inference
dispatch, or unbound request-to-receipt identity produce `HOLD`.

The strongest outcome is `SOURCE_CLAIM_GRAPH_FOR_OWNER_REVIEW` and **never**
`production_qualified`, `deployment_authorized` or actual signature
verification. All upstream verifier and byte-matching facts are **untrusted
claims** until independent provider/signer/evaluator owners read back and
authenticate the real source, artifact and runtime. See
[the source-to-runtime and global prior-art contract](docs/SOURCE_RUNTIME_CLAIM_GRAPH.md)
and the opt-in synthetic tests in `tests/test_runtime_claim_graph.py`.
This module performs no cloud calls, signer checks, model execution,
publications or scheduler actions and does not change `crosscheck()`.

## Experimental dream next-cycle comparison — explicit predicates only

`szl_crosscheck.dream_predicate.review_next_cycle()` provides a
**source-only, non-authorizing** check for measurable next-cycle dream
hypotheses. A natural-language statement such as "target 80% GPU
utilization" **cannot** turn 0% utilization into `PASS` without an
explicit, previously frozen operator (`ge`, `le`, etc.), metric,
unit, threshold, cycle binding, timestamp and independent evaluator
claim. The code never tries to infer a comparison direction from words.

Results are labeled `DECLARED_PREDICATE_MET_UNATTESTED`,
`DECLARED_PREDICATE_NOT_MET_UNATTESTED` or `HOLD`, **never production
qualification**. Caller-provided hashes, timestamps, telemetry and
evaluator identities remain unauthenticated. No new auditor, GPU job,
agent workflow or workstation setting is created. See
[the legacy false-positive and adoption contract](docs/DREAM_CHECK_SEMANTICS.md)
and synthetic `tests/test_dream_predicate.py`.

## Native BM25 adapters

`szl_crosscheck.adapters.stdlib_retrieval(chain, context)` validates the native
stdlib chain and requires its final `run.context` to equal the supplied context.
Its final `run.result` must be a measured BM25 result at the declared cutoff.
`fastapi_retrieval(response, context, captured_inputs)` checks the HTTP response's
dataset, qrels, model/config and result hashes, then binds all three captured
input hashes. When `query_hash` is supplied, it must also match the captured
queries using the native producer's SHA-256 over UTF-8 JSON with sorted keys,
default ASCII escaping and default (noncompact) separators. Null, malformed or
mismatching supplied hashes are rejected. This matches the
[pinned retrieval-bench producer](https://github.com/szl-holdings/retrieval-bench/blob/d16b1c8945725f266af25dc0f28ff65314f6100d/retrieval/runner.py#L30-L65).

The normalized envelope records `native_query_hash_state = MATCHED` when that
hash matches. Historical responses that omit the field remain supported with
`native_query_hash_state = UNVERIFIED_LEGACY` and an explicit capture-only limitation;
an absent field is different from a supplied null or invalid hash. In both cases
request capture and context remain caller-declared. Matching hashes establish
input integrity, not proof of server execution, semantic accuracy or signer identity.
Both adapters compare only the shared nDCG@10 and Recall@10 by default; they
retain the complete native records, including non-compared metrics.

Context is an object containing `machine` (`identity`, `cpu`, `os`, `python`),
`dataset_revision`, `model_revision`, `parameters` (`top_k`, `k1`, `b`),
`input_hashes` (full SHA-256 values for `corpus`, `queries`, `qrels`) and
`source` (`repository` and full 40-character `commit`). Input hashes use UTF-8
JSON with sorted keys, compact separators, default ASCII escaping and no NaN.
Do not relabel fixture inputs as a real benchmark. Source commits and input
hashes support reproducibility; unsigned receipts do not prove signer identity.

Machine identity fields, dataset/model revisions, and source repository names
must be nonblank strings. Comparison contexts use canonical JSON equality,
excluding the independent implementation's `source` record: Boolean, integer,
and floating parameter values remain distinct, including inside nested values.
Different contexts across harnesses are `INCOMPARABLE`; mixed contexts within a
single chain are `INVALID`. JSON key ordering does not affect compatibility.
Native adapter context and cutoff bindings preserve the same JSON type
distinctions. The stdlib adapter binds the full native context, including source;
source is excluded only when comparing independent implementations.

## Recorded native run

`evidence/2026-09-05/crosscheck-native-scifact-20260905.json` records an actual
same-machine run over all 5,183 cached public SciFact documents and 300 test
queries. The FastAPI side was called using an actual loopback HTTP POST and
the ephemeral server was stopped afterward. With identical inputs and BM25
parameters, nDCG@10 was 0.6380 (stdlib) and 0.6643898053153046 (FastAPI).
The 3.972% relative difference is **DIVERGENT** at the declared 1% tolerance.
The native tokenizers differ; this receipt demonstrates the disagreement,
not interchangeability or a performance ranking. Full normalized input chains,
native records, source pins and input hashes are retained. CI recomputes both
the complete bundle hash and dual report; it does not rerun the corpus benchmark.

## Independent Lean-build comparison

`schemas/lean-build-comparison-v1.json` and
`szl_crosscheck.validate_lean_build_receipt` define a second, deliberately
narrow comparison plane for large Lean builds. The target is bound to an exact
artifact digest, Lean version, entrypoint, theorem name, reference-statement
digest and declared axiom surface. Each harness must record its own implementation
digest, runner identity, exact source revision, rebuild and kernel outcomes,
statement observation, axiom observation, final-chain `sorry` count, dependency
cone and log digest.

The semantic validator recomputes every comparison field and the final verdict:

- `CONSISTENT` means all required bounded observations agree across independently
  identified harness implementations and runners;
- `DIVERGENT` names a complete but disagreeing statement, axiom, dependency or
  kernel observation;
- `INCOMPARABLE` is mandatory when independence, target identity, execution,
  statement fidelity, dependency evidence or final-chain evidence is incomplete.

A caller cannot write `CONSISTENT` over disagreeing or incomplete evidence: the
receipt fails validation unless its comparison, verdict and ordered reasons are
exactly derivable from the observations. This contract never emits `BREAK` or
`PROOF_VALID`. Comparison consistency is not proof validity, theorem correctness,
security, or production readiness; the Lean kernel's own check remains the
relevant formal check.

```python
from szl_crosscheck import validate_lean_build_receipt

validated = validate_lean_build_receipt(receipt)
print(validated["verdict"], validated["verdict_reasons"])
```

## SCITT action-receipt profile

`szl_crosscheck.scitt_profile` projects one crosscheck comparison report into
a JSON profile of IETF SCITT AI-Agent Action Receipts
([draft-noa-scitt-ai-agent-receipt-01](https://datatracker.ietf.org/doc/draft-noa-scitt-ai-agent-receipt/),
Aug 2026, Standards Track). The crosscheck is the acting agent; the dual-chain
comparison is its action, carried as SCITT-shaped claims (`iss`, `sub`, `cti`,
action type, payload). This is a JSON profile of the draft's claim roles, not
a COSE/CBOR implementation and not a transparency service.

The verifier is deny-first and allowlist-total: every claim, envelope key,
action type and verdict it accepts is listed in the module, and anything
outside an allowlist fails closed with a `SCITT_HOLD_*` verdict. The
comparison verdict itself is allowlisted to the four real crosscheck
verdicts, so a fabricated verdict never passes. When the full report (and
optionally both chains) are supplied, the dual-receipt digest, the verdict,
both terminal hashes and the chain linkage are recomputed on verification, so
a tamper-and-rehash attack that repairs every local digest still fails on the
report seal. A credential fragment in any claim is refused, never stripped.
Receipts remain **UNSIGNED_HONEST**; a fabricated signature or tier is
rejected rather than interpreted. `run_conformance()` executes the full
negative-conformance case table (15 mutation classes plus 3 linkage cases,
every one must fail closed) and seals the result in a wall-clock-free digest
receipt. An accepted envelope means the local shape, digests and linkage
recomputed exactly — never trust.

```python
from szl_crosscheck.scitt_profile import build_scitt_receipt, verify_scitt_receipt

receipt = build_scitt_receipt(report)
result = verify_scitt_receipt(receipt, report=report, chains=(chain_a, chain_b))
print(result.verdict, result.reason, result.details.get("linkage"))
```

## What this is NOT

- Not a re-measurement tool; it verifies and compares what the harnesses already receipted.
- Not a comparison of every measurement by default: only shared MEASURED lanes with shared metric keys are compared, and omitted measurements are not established as checked.
- Not a cross-hardware comparison: numbers from different hardware remain incomparable by design.
- Not hardware attestation: matching environment and dataset fields are declared evidence.
- Not a claim that the retrieval HTTP service emitted a chain or attested the caller's context.
- Not an arbitrary-precision receipt format; tolerance decisions use the reported floating delta.
- Not a comparison after failed verification: a failed chain produces `INVALID`, and tampering voids the run.

## License

Apache-2.0 — see LICENSE (same text as the org's other bench repos).

Estate on Hugging Face: models, datasets and Spaces are published under the [SZLHOLDINGS](https://huggingface.co/SZLHOLDINGS) org.
