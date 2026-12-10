# Decisions, Problems and Open Questions (v0.5)

Companion to `Architecture.md` (current design) and `architecture_indepth.md` (module details and planning). This file is the single place for what was decided, why, what is wrong today, and what is still open.

ID schemes: **DR#** decision record · **Q#** question (resolved or open) · **PR#** known problem. AU-# items refer to `related_work_dynamic_rest_api_testing.md` §9.

---

## 1. Decision log (current state)

| ID | Decision | Status |
|---|---|---|
| DR1 | SQLite for events and models behind a narrow `Store` adapter | active |
| DR2 | mitmproxy as the system's proxy engine | superseded by DR13; mitmproxy survives only as the lab recorder (DR17) |
| DR3 | Gateway engine is a pure function, separate from any transport | active |
| DR4 | Two proxy modes (capture, reverse test) | superseded by DR13 and DR17 |
| DR5 | Direction-based scope; blocked requests recorded with their own verdict | active |
| DR6 | `undocumented_policy` has no default; unset refuses to start | active |
| DR7 | TLS terminated in the proxy adapter | superseded by DR13 |
| DR8 | Spec parsing split: thin loader, heavier analyzer | active |
| DR9 | Imported HAR is ingestion, not traffic | active |
| DR10 | Approvals come from run configuration, per stage scope, never from a client header | active (updated) |
| DR11 | State restoration as an opaque per-app trigger; an optimization only, the design must not depend on it | proposed; supervisor confirmation pending, non-blocking |
| DR12 | Durable group-commit writer; no Kafka, no journal for now | active |
| DR13 | Normalizer plus in-process gateway client; the client is the only HTTP path for system traffic | active |
| DR14 | RunTrace is lab tooling and a HAR emitter; outside the system boundary and safety KPI | active |
| DR15 | Gateway is client-agnostic; no client-specific headers | active |
| DR16 | Ground-truth isolation: labels never in requests, HAR, or system artifacts | active |
| DR17 | mitmproxy is used only by the lab recorder; not part of `src/` | active |
| DR18 | Runtime egress guard: process-level audit hook denies any socket or subprocess outside an admitted `client` request; violations abort the run | active |
| DR19 | Dependency edges are planning hints with three evidence tiers (spec, HAR-observed, runtime-confirmed) plus refuted; pruned or re-ranked automatically in the build phase only | active |
| DR20 | No DB adapter; response-based fallback with evidence levels E1/E0 | active |
| DR21 | Unknown operations are run to classify, on sacrificial objects, after creates; learned tags live in a `tags.json` overlay, not in the allowlist | active (updated) |
| DR22 | `ineffective_attempt`, `existence_leakage`, `wrong_401` recorded as secondary findings | active |
| DR23 | Crawler is a producer, not a network client: every browser request is fulfilled through `client` with the scope-only profile (correct host and port, redirects, budgets, kill switch, audit); the crawl stage runs only when `crawler.enabled` is true | active (revised; redirect amendment approved, conditions under test) |
| DR24 | No calibration stage: status and body are compared with the owner baseline each probe sequence produces; volatile-field masking lives in inference | active |
| DR25 | Footprint change detection uses normalized whole-response hashing plus a flat path-level JSON diff; no Merkle or block hashing | active |
| DR26 | Footprint is the object's own GET plus its collection endpoint; the generic relation module is deferred | active |
| DR27 | Dependency edges use three tiers (spec, HAR-observed, runtime-confirmed) plus refuted; supersedes D0 to D4 in DR19 | active |
| DR28 | Execution is serial: one request in flight per run; the concurrency budget is dropped | active |
| DR29 | `control` is file-based (review queue file, kill-switch file); Burp adapter deferred; `restoration` module not built | active |
| DR30 | Flow generation is hybrid: observed HAR flows and declared workflows, plus an on-demand shortest prefix chain per operation; no root-to-terminal enumeration | active |
| DR31 | Inventory carries sessions per actor and optional business-logic hints (object bindings, role-to-operation lists) in YAML; tester-authored in Phase 1, LLM-converted candidates in Phase 2; hints enter the model as `human_confirmed` seeds; unlisted means unknown unless declared exhaustive | active |

---

## 2. Questions resolved

| ID | Decision | Recorded in |
|---|---|---|
| Q-1 | Enforce at runtime with a process-level egress guard | DR18 |
| Q-2 | Superseded by Q-26: hybrid flow generation | DR30 |
| Q-3 | Three evidence tiers (spec, HAR-observed, runtime-confirmed); automatic prune and re-rank by runtime feedback in the build phase; normative rules still need a human or probe evidence | DR19 |
| Q-4 | JSON artifacts, stable IDs, normalization version pinned in the model | in-depth §8, §9 |
| Q-5 | Actor identity from the inventory; per-actor HAR as fallback | in-depth §6, §7 |
| Q-6 | Recorder writes raw per-actor HAR (lab synthetic credentials); `ingest` redacts on store | in-depth §13.1 |
| Q-7 | Opaque ordinal (`_seq`) per HAR entry; sidecar keyed by actor file and ordinal; no labels in the HAR | in-depth §13.2 |
| Q-8 | No DB adapter; fall back to response-based evidence levels | DR20 |
| Q-9 | Calibration stage removed; baselines come from each probe sequence; HAR trust thresholds as proposed | DR24, in-depth §10.4 |
| Q-10 | Heuristic lists and weights tuned only on development apps, frozen before held-out | in-depth §8 |
| Q-11 | Secondary classes are recorded as findings | DR22 |
| Q-12 | Unknown operations run to classify, on sacrificial objects, after creates; destructive ones can be pre-declared | DR21 |
| Q-13 | Crawler may use the least strict gateway policy but must still enforce the correct host; enforced by fulfilling every browser request through `client` | DR23 |
| Q-14 | Keep the latest run's logs only | in-depth §1 |
| Q-15 | Restoration trigger is an optimization only; the pipeline must pass with reset disabled | DR11 |
| Q-17 | An E1 verdict on a write, delete or transition is a candidate until human review; counted separately in precision | DR20 |
| Q-18 | Operations with no creatable target are skipped and reported as `skipped_by_config` unless allowed per operation | DR21 |
| Q-19 | Learned tags do not go into the allowlist. The coupling existed only because the current builder writes `destructiveness` into each allowlist entry and the engine reads it there. Tags become a separate versioned overlay (`tags.json`) read by `decide()`; precedence is declared in `gateway.yaml`, then learned, then `unknown`; the more restrictive wins on conflict. This withdraws the earlier "allowlist v2" proposal | DR21 |
| Q-25 | Trim candidates: adopted `control` file-based, Burp adapter deferred, `restoration` not built, block hashing replaced, footprint limited, dependency tiers collapsed, serial execution. Kept as is: crawler and frontend field-access (needed by the excessive-data-exposure oracle), evaluation metrics (owned by another team member) | DR25 to DR29 |
| Q-26 | Hybrid flow generation accepted | DR30 |
| Q-27 | `wrong_401` stays as a secondary finding class | DR22 |
| Q-28 | A config flag decides whether the crawler runs (`crawler.enabled`, default false) | DR23 |
| Q-30 | DR23 redirect amendment approved: the handler follows each redirect hop through the sender (each hop checked and audited, loop cap), navigations get a meta-refresh page, 307/308 are aborted, CORS preflights are answered inside Playwright. Conditions, tested by the user: `Set-Cookie` on redirect responses, IP-literal backstop, HTTPS and WebRTC/UDP | DR23 |
| Q-20 | Inventory includes the available sessions per actor and an optional `business_rules` section (object bindings such as `cart_id: user-bound`, `document_id: tenant-bound`, and authorized operations per role) | DR31 |
| Q-21 | `policy_source` is derived, not configured: no `business_rules` means `inferred`, present means `hybrid`; the run record stores `hints_hash`; the evaluator reports hybrid runs separately and does not score RQ1 inference on them | DR31 |
| Q-22 | No supervisor change needed: the inventory stays the third declared input ("where available") and gains an optional section; the Phase 2 LLM conversion falls under the planned AI work. Inform the supervisor | DR31 |
| Q-24 | Out of scope for the architecture: the system is target-agnostic and the lab app choice belongs to the lab and evaluation owner | none |

---

## 3. Open questions

| ID | Question | Proposal |
|---|---|---|
| Q-23 | Safety KPI wording for crawler traffic | adopt: 100% of crawler requests pass through `client`; zero requests to out-of-scope hosts; the operation-level KPI applies to strict-profile traffic only |
| Q-31 | Egress guard subprocess allowlist: DR18 denies subprocess with no exceptions, but the crawler needs Playwright's driver. Proposal: `allowed_executables`, empty by default, filled only by the crawl stage from config | approve (see `dispatch_safety_path.md` §6) |


### 3.1 Deferred to implementation

| ID | Question | When |
|---|---|---|
| Q-16 | Egress guard classes for Phase 2: an `llm` class for the planner's API host, and a ban on subprocesses | when the planner is designed |
| Q-29 | Crawler spike: does route-and-fulfil work for navigation, cookies, redirects, CORS, service-worker blocking and the block-all-hosts backstop? Conditions under test by the user (Q-30): `Set-Cookie` on a 3xx, IP-literal backstop, HTTPS, WebRTC/UDP, redirect-loop cap. Fallback is recorded in DR23. Also pick the crawl target | when the crawler is implemented |
---

## 4. Known problems register

| ID | Problem | Where | Status / linked decision |
|---|---|---|---|
| PR-1 | Approval is read from a client header, and target configs use wildcard `approved_patterns` (`method: "*", path: "*"`), so any client can self-approve writes | `src/gateway/engine.py`, `config/*/gateway.yaml` | open; DR10, DR15 |
| PR-2 | The proxy addon trusts client headers for actor, `valid_request`, `operation_id`, `case_id`; `case_id` reaches the target | `src/proxy/addon.py`, RunTrace | open; DR15, DR16; lab side now |
| PR-3 | RunTrace's client follows redirects (`urlopen`) | `src/proxy/client.py` | open, low; lab-only after DR14 |
| PR-4 | Kill switch is fixed at startup by an environment variable; `KillSwitch` class unused; no runtime control | `src/proxy/addon.py`, `src/gateway/kill_switch.py` | open |
| PR-5 | Budget counts blocked requests; `configure()` swaps state with `__dict__.update`; response hash covers possibly compressed bytes | `src/proxy/addon.py` | open, minor; moot if the addon is rewritten as the recorder |
| PR-6 | RunTrace client lives under `src/`, and `mitmproxy` is a system dependency | `src/proxy/client.py`, `pyproject.toml` | open; DR14, DR17 |
| PR-7 | HAR export redacts `Authorization`, so token-based actor attribution would fail | `src/proxy/har_export.py` | open; Q-6 |
| PR-8 | Store rejects unknown event fields and has no typed evidence table, which `proposal.md` extensibility needs | `src/store/store.py` | open; DR31 |
| PR-9 | `families.yaml` is marked frozen while its decisions are pending; D3 needs the secondary-class clause | `docs/Taxonomy/families.yaml` | open; AU-5, DR22 |
| PR-10 | `Oracle_BOLA` flags only when both owner and tenant differ (misses same-tenant non-owner) and flags on 2xx alone | `docs/Taxonomy/README.md` | open; AU-6 |
| PR-11 | WSTG mapping: ATHZ-02/03/04 conflated; evidence link for C02 points to INFO-01 | `docs/survey_and_boundary.md` | open; AU-3 |
| PR-12 | Non-overlap matrix and Gap 2 wording outdated against EvoMaster and BACScan | `survey_and_boundary.md`, `research_gaps.md` | open; AU-1, AU-2 |
| PR-13 | References [7] to [9] in the project description cannot be verified | project description | open; AU-11 |
| PR-14 | `research_questions.md` contains a splice (RQ3 cut off, RQ1 repeated, dangling heading) | `docs/research_questions.md` | open; AU-13 |
| PR-15 | Boundary freeze names crAPI as primary range; `proposal.md` puts ShopFlow and TenantDesk first | `survey_and_boundary.md`, `proposal.md` | open, low; lab and evaluation owner |
| PR-16 | `workflow.md` and `families.yaml` assume reset and DB readback in places | `workflow.md` C2, §5.1 | open; amendments below |
| PR-17 | Target gateway configs still set `max_concurrency: 2` and the addon code keeps a concurrency budget | `config/*/gateway.yaml`, `src/proxy/addon.py` | open, minor; DR28 |
| PR-18 | Inventory loader rejects unknown keys and allows one credential source per actor; DR31 needs `sessions`, optional `business_rules` and preserved reserved keys | `src/inventory/loader.py` | open; DR31 |
| PR-19 | The host-block backstop test uses a hostname (`localhost`); the lab targets are loopback IP literals, which resolver rules may not cover | `tests/capture/dr23` | open; verify, fall back to a dead-proxy launch option |
| PR-20 | `/users/` and `/users` normalise to the same path; the client must forward the canonical path so the decided and sent paths agree | normalizer, engine, client | open; client contract |
| PR-21 | `src/capture` crawler has no redirect handling and no host-block backstop; must not be run until rebuilt on `client` | `src/capture/` | open; DR23, Q-30 |

Retracted: an earlier note that `decide()` is default-allow and that `redact_payload()` is a pass-through stub is no longer accurate. The current engine blocks on a missing allowlist, an undocumented operation and the kill switch, and `redact_payload()` is implemented.

---

## 5. Pending amendments to other documents

**`workflow.md`**
1. C2 precondition: drop "resettable target"; classification runs on sacrificial objects; read-only mode only when planting is impossible.
2. C2.4 and R8: `disabled_tags` block attack probes, not classification runs; classification has its own approval scope. Tags are a separate overlay, not an allowlist field.
3. §5 evidence rules and §8 row "No readback": replace `needs_review` by the evidence-level mapping (E3 to E0).
4. §5.1 "no readback": the DB adapter is no longer a fallback; remove it from the module table.
5. A9 crawler enforcement: resolved by DR23 (every browser request is fulfilled through `client`; spike Q-29 pending).
5b. Calibration (section 5, stage [E], `signatures`, `distinguishable`, `status_unreliable`): remove per DR24; the allow baseline becomes the first step of each probe template; keep the nonexistent-id step for `existence_leakage`.
6. Inputs table (inventory row: sessions plus optional business-logic hints, DR31) and principle 1 (the ground-truth model is the lab's scoring model; hints supplied through the inventory are allowed input, recorded through `hints_hash`).
7. C2.1 step 3 (relation module) and C2.2/C2.3 (footprints, block hashing): footprint is the object's own GET plus its collection endpoint; normalized hash plus flat path diff (DR25, DR26).
8. Concurrency: execution is serial (DR28).
9. [B] item 2 and the flow bullet under "Resolved by team decision": replace root-to-terminal enumeration by hybrid flows (DR30); C2.4 ordering applies per prefix chain.

**`families.yaml` and taxonomy:** D3 clause for secondary classes; "2xx with no effect is safe for violation purposes" (R1); fix the `Oracle_BOLA` logic; WSTG mapping (ATHZ-02/03/04, APIT-03, BUSL-02/05).

---

## 6. Decision rationale
**DR1 SQLite for events and models.** Concurrent writes and UI reads, cross-run queries, Phase 2 aggregates over 10+ seeds, one file in the reproducibility package. Narrow `Store` adapter limits reversal cost. Rejected: JSON files (whole-file rewrites), Postgres or Mongo (overkill now).

**DR2 (superseded) mitmproxy as the system's proxy engine.** Dropped by DR13 because the gateway originates its own requests. mitmproxy returns only as the lab recorder (DR17).

**DR3 Engine separate from any transport.** Pure and unit-testable; shared by every producer; supports "100% of system requests through the gateway".

**DR4 (superseded) two proxy modes.** Human capture moved to external tools; system traffic uses a fixed upstream in the client.

**DR5 Direction-based scope, explicit gateway verdict.** Outbound checked, inbound passed; blocked requests recorded with their own verdict so the oracle cannot mistake them for application denies.

**DR6 No default for `undocumented_policy`.** Shadow-API handling is a deliberate per-run choice.

**DR7 (superseded) TLS terminated in the proxy.** Replaced by the client as the only TLS endpoint (client role), with explicit host-scoped trust.

**DR8 Spec parsing split.** Thin loader first for the allowlist builder; heavier analyzer later on top.

**DR9 Imported HAR is ingestion.** Stored with its own origin and verdict; excluded from oracle verdicts and forwarding/safety KPIs; still feeds coverage and inference.

**DR10 Approvals are pre-configured.** No interactive hold in the first iteration; the approved set is part of the config hash recorded with each run. Updated: approval is granted by run configuration, not by a per-request client header.

**DR11 (pending) state restoration as an opaque per-app trigger.** The tool does not parse seed data, so it cannot use it as model input or ground truth. Needs the supervisor's answers in `workflow.md` P1.

**DR12 Durable group-commit writer; no Kafka, no journal.** Callers released only after their batch commits, with a write-ahead request record. Kafka rejected: same durable-ack wait as a local commit, adds a broker. A journal file is the next step only if benchmarks show SQLite stalls.

**DR13 Normalizer plus in-process gateway client (reaffirmed).** The client originates every system request as a TLS client, keeping enforcement in one place; human capture stays in external tools. Accepted consequences: enforcement is in-process (mitigated by the HTTP-import boundary test and lab network isolation, Q-1), the KPI is scoped to system-sent requests, and actor labels come from the inventory. Weighed against an out-of-process proxy for system traffic: the proxy adds client-independent enforcement and browser coverage but needs a second process and inferred context; the team chose the client. Cost of reversing: low.

**DR14 RunTrace is lab tooling and a HAR emitter.** A temporary crawler substitute for apps without a frontend; outside the system boundary, the safety KPI and oracle inputs.

**DR15 Gateway is client-agnostic.** Actor from credential, operation from allowlist match, approval from run config; run context travels in a lab sidecar. Removes spoofable labels.

**DR16 Ground-truth isolation.** Labels never appear in a request, a HAR or a system artifact; only the evaluator reads them. Enforced by boundary tests.

**DR17 mitmproxy is used only by the lab recorder.** It captures RunTrace traffic as HAR for ingest; it is not part of `src/`, not in the system dependencies, and not an enforcement point. Cost of reversing: low.

**DR18 Runtime egress guard.** In-process enforcement is only a convention unless something denies the alternatives at runtime. A Python audit hook plus an admission context variable makes any connection outside an admitted `client` request an abort. Weighed against deployment-only network isolation: the guard works on any host and is testable in CI, but only guards this process; container or OPNsense egress rules remain optional defense in depth. Cost of reversing: low.

**DR19 Dependency edges are planning hints.** They choose which sequences to try, so automatic pruning and re-ranking from runtime feedback is acceptable in the build phase and frozen at model freeze. Refutation needs two independent failures with satisfied preconditions; refuted edges are kept and retested. Normative rules keep the human or probe-evidence requirement.

**DR20 No DB adapter; response-based fallback with evidence levels.** The system cannot assume access to the target's database. Readback comes from the API; when absent, the verdict falls back to the response and is labelled E1 or E0. Risk: response-based oracles are known to be error-prone on modifications, so writes at E1 are reviewed by a human (Q-17) and precision is reported per level.

**DR21 Unknown operations are classified by running them.** Reset is not mandatory (DR11 is pending), so classification uses sacrificial objects, orders destructive operations after creates, and honors pre-declared destructive operations in `gateway.yaml`. Learned tags live in a separate versioned `tags.json` overlay read by `decide()`; the allowlist is not regenerated (Q-19). Accepted risk: irreversible non-object effects.

**DR22 Secondary finding classes.** `ineffective_attempt`, `existence_leakage` and `wrong_401` are reported as findings, separate from the five families, so they are visible without distorting precision and recall.

**DR23 Crawler is a producer, not a network client (revised).** The goal is that 100% of crawler requests are guarded before they are made. That holds only if the request is originated by the gateway path, so the browser must not open its own connections. A Playwright route handler normalizes each browser request, sends it with `client` under the `scope_only` profile, and fulfils the browser with the response; redirects are handled by the handler itself, because tests showed that a fulfilled 3xx is followed by the browser without re-entering the handler: fetch and XHR redirects are followed through the sender (each hop checked and audited, with a loop cap), navigation redirects are answered with a meta-refresh page so the next hop is a fresh browser request, 307 and 308 are aborted as unsupported, and CORS preflights are answered by Playwright itself so no OPTIONS reaches the server. The policy stays the least strict one, as decided in Q-13: correct host and port, redirect re-check, budgets, kill switch, audit, with no operation allowlist, destructiveness gate or approval. Because nothing should need a real connection, the browser is also launched with all hosts blocked as a backstop. The crawler lives in `src/capture/` and depends on `client`; the gateway engine stays pure (DR3), so merging the crawler into the engine is not needed to get the guarantee. Consequences: the browser's parallel requests are serialized through the client (DR28); WebSockets and streaming are unsupported; UI actions can still mutate state without a destructiveness gate; crawler events are capture evidence like imports, never probe evidence. The crawler stays in scope because the frontend-derived allowed-field-set oracle for excessive data exposure depends on it, and it runs only when `crawler.enabled` is true. A spike (Q-29) must confirm the approach works with navigation, cookies, CORS and service workers. Cost of reversing: low.

**DR24 No calibration stage.** Calibration probes existed to learn how the app expresses allow and deny. Since the evidence compares both status and body against the owner's own response from the same sequence, deny signatures are not required, and an indistinguishable response is simply E0. Three things calibration did survive, folded elsewhere: the owner baseline (first step of every probe sequence), volatile-field masking (two owner reads, in `inference`), and the nonexistent-id request that `existence_leakage` needs (a step in the F1/F4 templates). Dropped: the `signatures` artifact, the `distinguishable` and `status_unreliable` flags, malformed-input probes and the calibration-quality metric. Accepted risk: an app that returns 200 with an error body for denials relies on body comparison; if the body carries no distinguishing data the verdict is E0 and goes to review. Cost of reversing: low.

**DR25 Flat diff instead of block hashing.** The Merkle-style design localized changed paths by comparing hash trees. A flat JSON diff of normalized before and after bodies gives the same changed-path set at lab scale with far less code; a normalized whole-response hash still serves as the cheap equality check. Cost of reversing: low.

**DR26 Footprint limited to the object's GET and its collection.** The generic relation module scored which reads relate to which writes. For Phase 1 the affected-party readback needs only the object's own GET and the collection endpoint (for list contents and counts). Related-object reads are added only where the dependency graph declares them. Accepted risk: side effects on unrelated objects are missed and routed to `needs_review`.

**DR27 Three dependency tiers.** D0 to D4 distinguished cases that never changed a decision. The basis (`name_type` vs declared link) is kept as an attribute and the observation count breaks ties.

**DR28 Serial execution.** Stateful mutation cannot run concurrently on shared state, so a concurrency budget only added a path for error. Rate limit, request cap and kill switch remain.

**DR29 File-based control, Burp deferred, no restoration module.** A web UI and queue API are Phase 2 human-in-the-loop work; Phase 1 needs a reviewable file and a switch the gateway reads at runtime. HAR is the only input format required; the adapter interface stays. The restoration trigger is pending the supervisor and the design does not depend on it, so only the config key is reserved.

**DR30 Hybrid flow generation.** RESTler grows sequences at runtime and prunes combinations the service refuses; RestTestGen uses its dependency graph to order operations and updates it during generation; Morest updates its graph from execution feedback. None enumerates every root-to-terminal path. Here, planting needs only the shortest dependency chain per resource type, and the workflow-coverage KPI is counted against declared workflows, so eager enumeration with a cap would add cost and silently drop flows at the cap. `flows.json` holds observed HAR flows and declared workflows; `prefix(op)` computes the shortest dependency-satisfying chain on demand, preferring higher-tier edges, with deterministic tie-breaks so a given input always gives the same suite. Spec-only candidate flows are an optional capped report. Hidden preconditions are still learned at runtime (400/409 queues the operation after another). Cost of reversing: low.

**DR31 Inventory with sessions and optional business-logic hints.** Sessions per actor (several allowed, by credential source, never raw tokens) let the system test session boundaries and attribute traffic. The optional `business_rules` section gives object bindings and role-to-operation lists in YAML; it should raise precision when present and the system must still work when absent. In Phase 1 the tester writes the YAML. In Phase 2 an LLM may convert business documents into the same YAML, but the output is stored as a `candidate` with its source document hash, model and prompt version, and becomes `human_confirmed` only after human review; no live LLM runs during a test run. Hints enter the model as `human_confirmed` seeds with source `inventory`. A role-to-operation list is closed-world only if the role declares `exhaustive: true`; otherwise unlisted operations stay unknown (never deny). Hints for lab apps are authored independently of the ground truth and never reference planted flaws. Whether hints raise precision is a hypothesis, measured by comparing runs with and without them. Cost of reversing: low.

---

## 7. Revision history

| Version | Change |
|---|---|
| v0.1 | initial architecture (modules, engine, store, writer, config, DR1–DR13) |
| v0.2 | RunTrace reclassified as lab tooling; module map and contracts for `inventory`, `ingest`, analyzer, `model`, `client`; skeleton pipeline; DR14–DR16 |
| v0.3 | merged into two documents; D-A resolved (DR13 reaffirmed); DR17 added (mitmproxy lab-only); gateway rules updated (no header approval); recorder requirements, planning and consolidated open questions added |
| v0.4 | open questions Q-1 to Q-12, Q-14 resolved; DR18 to DR22 added; egress guard, dependency tiers, classification procedure, evidence levels, secondary findings and calibration proposal added; DB adapter dropped; workflow.md amendments listed |
| v0.5 | files renamed to `Architecture.md` and `architecture_indepth.md`; decisions, problems and open questions moved to `decisions.md`; Q-13, Q-15, Q-17, Q-18, Q-19 resolved; DR23 added; DR21 changed to a tag overlay; known-problems register added; stale default-allow and redaction-stub notes retracted |
| v0.6 | calibration stage removed (DR24); stages renumbered S1 to S9; Q-9 updated; workflow.md amendment added |
| v0.7 | trim candidates adopted (DR25 to DR29); crawler kept; flow enumeration reopened (Q-26); Q-27, Q-28 added; PR-17 added |

| v0.8 | crawler redesigned as a producer through `client` with a config flag (DR23, Q-28); hybrid flows (DR30, Q-26); `wrong_401` kept (Q-27); Q-29 spike added |
| v0.9 | inventory expanded (DR31); Q-20, Q-21, Q-22, Q-24 closed; Q-16 and Q-29 moved to deferred; Q-23 is the only open question |
| v0.10 | status.md reconciled: batch 2 and DR23 tests verified; module statuses and cut line reflected; Q-30 and PR-18 to PR-21 added |
| v0.11 | DR23 redirect amendment approved with conditions (Q-30); Q-31 added; safety-path dispatch spec drafted |