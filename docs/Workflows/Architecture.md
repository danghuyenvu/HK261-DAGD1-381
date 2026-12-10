# Architecture: Overall Structure (v0.5)

Living document. It states the current design only. Module internals and planning are in `architecture_indepth.md`; decisions, problems and open questions are in `decisions.md`; workflow semantics (stages, oracle rules, evidence) are in `workflow.md`.

Tags: **[CORE]** needed for the Phase 1 deliverable · **[OPTIONAL]** if time allows · **[DEFERRED]** Phase 2 or later.
Status values: **done** · **scaffold** (stub exists) · **next** · **later** · **pending** (supervisor decision).

---

## 1. The system on one page

**Purpose.** Test a Web/API target for authorization and business-logic flaws (F1 BOLA, F2 BFLA, F3 BOPLA, F4 tenant isolation, F5 bounded workflow abuse) with replayable, effect-based evidence, inside an authorized lab.

**Inputs (the only three).**
1. OpenAPI specification(s)
2. Passive HTTP traffic captures (HAR)
3. Inventory data, where available (hosts, actors and their sessions, credential sources, and optional business-logic hints)

Everything else (ownership, roles, state rules, dependencies, field sensitivity) is inferred or discovered by the system and carried as `inferred` until probed or confirmed by a human.

**Outputs.** Findings (`violation | safe | needs_review`) with redacted request/response evidence, before/after state, and a replay script; a frozen, versioned model; a review queue; HAR/JSONL exports.

---

## 2. System boundary

```
 LAB / EVALUATION SIDE (not the tool)               SYSTEM (the tool)
 ┌───────────────────────────────┐                 ┌──────────────────────────────────────────┐
 │ cyber-range apps + reset      │                 │ inputs:  openapi  *.har  inventory       │
 │ RunTrace + mitmproxy recorder │── clean HAR ───▶│ ingest ─▶ analyzer ─▶ model (freeze)     │
 │   (stand-in for human/browser │                 │ planting ─▶ inference ─▶ probes ─▶ oracle│
 │    capture on apps w/o UI)    │                 │ gateway client ─▶ target (own traffic)   │
 │ sidecar + ground truth        │                 │ store ─▶ findings / needs_review queue   │
 │ evaluator (joins GT AFTER)    │◀─ findings/HAR ─│                                          │
 └───────────────────────────────┘                 └──────────────────────────────────────────┘
        never imported by src/                      never reads lab policy or ground truth
```

Boundary rules:
- `src/` never imports `lab-apps/` or `eval/`. Enforced by `tests/test_boundaries.py`.
- Lab labels (case IDs, expected outcomes, workflow/step labels) never enter a request, a HAR, or a system artifact. The evaluator joins them after execution.
- RunTrace and its recorder are lab tooling. Their traffic enters the system only as imported HAR.

---

## 3. Layers

Dependencies point downward only. Stages communicate through the store and run-folder files, never by calling each other.

| Layer | Responsibility | Modules |
|---|---|---|
| **L7 Orchestration** | run lifecycle, stage sequencing, review and control surface | `pipeline`, `cli`, `control` |
| **L6 Judgement** | decide violation / safe / needs_review from evidence and the frozen model | `oracle`, findings |
| **L5 Testing** | produce valid state and targeted probes | `planting`, `inference`, `probes` |
| **L4 Model** | versioned, immutable representation the oracle reads | `model` |
| **L3 Safety and transport** | decide which requests may leave, and send them | `allowlist`, `gateway` (engine), `proxy/normalizer`, `client` (+ `egress_guard`) |
| **L2 Understanding** | turn the three inputs into typed structure | `spec` (loader, analyzer), `ingest`, `inventory` |
| **L1 Persistence** | durable, append-only evidence | `store` (+ `StoreWriter`) |
| **L0 Common** | dependency-free shared utilities | `common` |
| **Lab side** | capture stand-in, labels, scoring | `lab/runtrace` (+ recorder), `lab/sidecar`, `eval/` |

---

## 4. Module map

| # | Module | Role | Depends on | Tag | Status |
|---|---|---|---|---|---|
| 1 | `common` | types, hashing, redaction, ids, config, logging | none | CORE | done |
| 2 | `store` | SQLite events, models, findings; durable writer | 1 | CORE | done |
| 3 | `spec/loader` | OpenAPI → normalized operations | 1 | CORE | done |
| 4 | `allowlist` | generate per-target allowlist | 3 | CORE | done |
| 5 | `gateway` | pure policy engine: `decide()` | 1, 4 | CORE | done (fail-closed) |
| 6 | `proxy/normalizer` | raw request → canonical `GatewayRequest` + hashes | 1 | CORE | done |
| 7 | `client` + `egress_guard` | only HTTP client of the system (admission, write-ahead, response commit) plus a process-level runtime guard that denies any other socket or subprocess | 2, 5, 6 | CORE | next |
| 8 | `inventory` | actors, sessions, hosts, credential sources, token→actor map, optional business-logic hints | 1 | CORE | done (DR31 delta pending) |
| 9 | `ingest` | HAR → events `origin=import` (Burp and other formats deferred) | 2, 6, 8 | CORE | next |
| 10 | `spec/analyzer` | operation classes, field classes, dependency graph, observed flows and on-demand prefix chains | 3, 9 | CORE | next |
| 11 | `model` | RSO, evidence tiers, observed state graph, freeze/versioning | 2, 10 | CORE | stretch |
| 12 | `planting` | objects with known owner via flows and HAR templates | 7, 10, 11 | CORE | stretch |
| 13 | `inference` | GET-first, footprints (object GET + collection endpoint), normalized hashing + flat path diff, destructiveness tags | 7, 12 | CORE | after cut line |
| 14 | `probes` | F1–F5 template mutation; each probe captures its own owner baseline | 11, 13 | CORE | minimum: baseline generators only; full templates after cut line |
| 15 | `oracle` | differential / property-policy / state-invariant verdicts | 11, 14 | CORE | after cut line |
| 16 | `pipeline` | stage registry, runner, run lifecycle | all | CORE | thin first |
| 17 | `control` | file-based review queue and kill-switch control file (no web UI in Phase 1) | 2, 5 | CORE | later |
| 18 | `restoration` | opaque per-app state-restoration trigger | 7 | OPTIONAL | not built; config key reserved (DR11) |
| 19 | `capture` (crawler, field-access) | optional HAR capture assistant; every browser request is fulfilled through `client` with the scope-only profile; runs only when `crawler.enabled` (DR23) | 7 | OPTIONAL | later |
| 20 | ~~DB read adapter~~ | dropped (Q-8): readback only through the API; fallback is response-based evidence levels | none | none | dropped |
| 21 | AI planner / ranker, ML ranking | Phase 2 | 11, 15 | DEFERRED | — |
| L1 | `lab/runtrace` + mitmproxy recorder | HAR emitter for apps without a frontend | lab only | lab | exists, relocate |
| L2 | `lab/sidecar` | run labels for evaluation | lab only | lab | next |
| L3 | `eval/` | join ground truth after run; metrics, coverage | lab only | lab | later |

Build order: 8 → 9 → 10 → 7 → L2 → 11 → 12 → 13 → 14 → 15 → 16 (the runner grows as stages land). Details and planning: `architecture_indepth.md` §15.

---

## 5. Pipeline overview

```
 openapi ──┐
 *.har ────┼─▶ S1 ingest + inventory ─▶ S2 analyze (a–d) ─▶ S3 build allowlist
 inventory ┘                                                        │
                                                                    ▼
 S4 plant ─▶ S5 infer ─▶ S6 freeze model_vN ─▶ S7 probe ─▶ S8 oracle ─▶ S9 report
  (traffic)   (traffic)    (immutable)          (traffic)    (no traffic)

 LAB / EVAL: join sidecar + ground truth after S9 → coverage, precision / recall / FPR
```

| Stage | Needs traffic | Gate |
|---|---|---|
| S0 crawl (optional, runs before S1, `crawler.enabled`) | yes, via `client` (scope-only profile) | kill switch, budgets, host scope |
| S1 ingest, S2 analyze, S3 allowlist | no | deterministic, hash recorded |
| S4 plant, S5 infer, S7 probe | yes, via `client` only | allowlist, budgets, egress guard, per-stage approval scope, isolation mode (reset optional) |
| S6 freeze, S8 oracle, S9 report | no | oracle reads only the frozen model and `forwarded` events |

---

## 6. Cross-cutting invariants

1. **Two kinds of state machine, never mixed.** Ground-truth model lives with the lab and only scores results; the inferred model is built by the tool and carries provenance and status.
2. **Observed is not normative.** An observation may propose a rule; promotion needs probe evidence or human confirmation.
3. **Build phase and probe phase are separate.** The model is frozen before probing; probes never write to it.
4. **A violation needs effect evidence**, not only a status code.
5. **Unknown is not deny.** Missing knowledge yields `needs_review`.
6. **One outbound path.** Every request the system sends passes `normalize → decide → admission → write-ahead → send → response commit` in `client`. No other module imports an HTTP library, and a runtime egress guard denies any connection or subprocess that does not come from an admitted `client` request. The optional crawler is no exception: its browser requests are fulfilled through `client` with the scope-only profile (DR23).
7. **Gateway verdicts are not target verdicts.** The oracle and coverage ignore events whose `gateway_verdict` is not `forwarded`.
8. **Gateway is client-agnostic.** No client-specific headers are parsed; actor comes from the credential via the inventory, operation from the allowlist match, approval from run configuration.
9. **Imported traffic is evidence, not forwarded traffic.** It feeds inference and HAR coverage and is excluded from oracle verdicts and the safety KPI.
10. **Redact after hashing.** Raw-body hash is computed before redaction; only redacted content is stored.
11. **Isolation beats ordering.** After any probe with observed effect the affected object is reset or re-planted. Every run records its `isolation_mode`.
12. **Determinism.** Same inputs produce byte-identical analyzer artifacts. Phase 1 test generation is template mutation, not fuzzing or ML.
13. **Safety fails closed.** If the audit record cannot be committed, the request is not sent.
14. **Runtime egress guard.** A process-level guard is installed before any stage runs; traffic stages refuse to start without it. Any egress outside an admitted request aborts the run.
15. **Every verdict carries an evidence level** (E3 readback, E2 indirect, E1 response-only, E0 status-only). Precision and recall are reported per level.
16. **Unknown operations are classified on sacrificial objects**, ordered after creates, and never on seed objects or the actor's own credentials. Reset is optional; the design does not depend on it.
17. **Serial execution.** One request in flight per run; shared state is never mutated concurrently.

---

## 7. Data contracts (names only; fields in doc 2)

| Contract | Produced by | Consumed by |
|---|---|---|
| `GatewayRequest`, `Verdict` | normalizer, `decide()` | `client`, store |
| `Event` (request side) + `EventResponse` (response side) | `client`, `ingest` | oracle, coverage, export |
| `Inventory` | `inventory` | `ingest`, `client`, `planting`, `model` |
| `operations`, `fields`, `deps`, `flows` | `spec/analyzer` | `model`, `planting`, `probes` |
| `model_vN` (immutable) | `model` | `oracle`, `probes` |
| `Finding` | `oracle` | report, review queue, evaluator |
| `allowlist.generated.json` | `allowlist` | `gateway` |
| lab `sidecar` + ground truth | lab | `eval/` only |

---

## 8. Repository layout

```
repo/
├── README.md  pyproject.toml  .gitignore            # runs/, .env, config/*/certs/*.key, *.db
├── config/<target>/  gateway.yaml  inventory.yaml  certs/lab-upstream.pem
├── src/                      # the tool; never imports lab-apps/ or eval/
│   ├── cli.py
│   ├── pipeline/   context.py  runner.py  stages.py
│   ├── common/     types.py  config.py  hashing.py  redaction.py  ids.py  logging.py
│   ├── store/      models.py  store.py  writer.py  schema.sql  export.py
│   ├── spec/       loader.py   analyzer/ (classify, fields, deps, flows)
│   ├── allowlist/  builder.py
│   ├── gateway/    engine.py  rules.py  budgets.py  audit.py  kill_switch.py
│   ├── proxy/      normalizer.py                    # canonicalization only; no transport
│   ├── client/     gateway_client.py  egress_guard.py   # the only HTTP client; runtime egress guard
│   ├── inventory/  loader.py
│   ├── ingest/     base.py  har.py
│   ├── model/  planting/  inference/  probes/  oracle/
│   ├── capture/  control/    # capture: optional crawler; control: file-based queue + kill-switch file
├── eval/           join_ground_truth.py  metrics.py # reads ground truth AFTER runs
├── lab-apps/
│   ├── custom/ ...                                  # target apps
│   └── tools/recorder/  recorder addon, RunTrace, sidecar writer   # lab-only mitmproxy
├── tests/          test_boundaries.py  store/ common/ allowlist/ gateway/ client/ ingest/ spec/
├── runs/<target>/  store.db  logs/  <run_id>/ {run.json, config.snapshot.yaml,
│                   allowlist.generated.json, artifacts/, exports/}
├── scripts/
└── docs/           Architecture.md  architecture_indepth.md  decisions.md  workflow.md  ...
```

---

## 9. Decisions, problems and open questions

Tracked in `decisions.md`: the decision log (DR1 to DR23), resolved and open questions, the known-problems register, pending amendments to other documents, the rationale for each decision, and the revision history. This document states only the outcome.