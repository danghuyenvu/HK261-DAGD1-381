# Architecture In-Depth: Module Details and Planning (v0.5)

Companion to `Architecture.md` (current design, kept clean), `decisions.md` (decisions, problems, open questions, rationale) and `workflow.md` (stage semantics, oracle rules). This file holds module internals, contracts and planning. Tags and status values are the same as in part 1.

Contents: 1 common · 2 store · 3 spec loader and allowlist · 4 gateway engine · 5 normalizer, client and egress guard · 6 inventory · 7 ingest · 8 analyzer · 9 model · 10 later modules (10.1 classification, 10.2 evidence levels, 10.3 secondary findings, 10.4 baselines and trust thresholds, 10.5 crawler) · 11 pipeline · 12 config · 13 lab side · 14 boundary tests · 15 planning

---

## 1. `common` (L0) [CORE]

| File | Content | Note |
|---|---|---|
| `types.py` | `GatewayRequest`, `VerdictRecord` | frozen dataclasses |
| `hashing.py` | `sha256_hex`, canonical fingerprint, response hash | raw-body hash before redaction |
| `redaction.py` | `redact_payload`, `redact_log_text` | credential keys, JWTs, cookies, body labels |
| `ids.py` | event/run id generation | caller assigns `event_id` (idempotent append) |
| `config.py` | load and validate `gateway.yaml` | `undocumented_policy` required; fails closed |
| `logging.py` | per-target, per-component rotating logs, redaction filter | most recent run only |

Rules: dependency-free; the only package every other module may import. Logs are for debugging; evidence is the `events` table.
Planning: verify `redact_payload` against the test suite and add the hash-before-redact test before any capture.

---

## 2. `store` (L1) [CORE]

Separate database file from the target's. Append-only events; WAL mode; all SQL inside `Store`; no generic `query(sql)`.

**Tables:** `schema_version`, `runs` (isolation_mode, allowlist/config hashes, seed_id, queue_stats), `actor_sessions` (labels only, never tokens), `events` (request side), `event_responses` (response side, merged by the adapter), `model_versions` (immutable), `findings`.

**Event fields:** run/workflow/sequence/step ids, ts, origin (`system | crawler | import`; `runtrace` imports arrive as `import`), actor, operation_id, method/host/path/query, gateway_verdict/reason/rule_id, valid_request, redacted request/response, `raw_body_hash`, `request_fingerprint`, `response_hash`, `normalized_hash` + `normalization_version`, before/after state hashes, case_id (import only, see §13), tag, undocumented, source_file, metadata.

**Store rules**
1. Callers assign `event_id`; append is idempotent on it.
2. Events and model versions are append-only; `put_model` raises on an existing version.
3. The store receives only redacted events; hash-before-redact is enforced in the normalizer and `client`.
4. Timestamps ISO UTC; bodies size-capped; parameterized SQL only.
5. Events return in insertion order within a run.

**`StoreWriter`** (durable write path used by `client`)
- Write-ahead: the request-side event is committed **before** the request is sent; if it cannot be committed within `audit_timeout_ms`, the request is not sent (gateway block `audit_unavailable`). The response side is committed before the caller receives the response.
- A crash between the two leaves an event with no response row, reported as `incomplete`; the oracle excludes it and the run summary counts it.
- Group commit: one writer thread drains up to `batch_max_events` or `batch_max_ms` in one transaction, then resolves each caller's future.
- Backpressure: pressure = max(events/queue_max_events, bytes/queue_max_bytes). Below 0.5 normal; 0.5 to 0.9 throttle (scale rate budget); above 0.9 pause forwarding with bounded wait; unhealthy writer or commit over timeout fails closed and marks the run `degraded`. Nothing is dropped.
- Durability: WAL `synchronous=NORMAL` (process-crash safe); `FULL` for power-loss safety.
- Reads use a pooled read-only connection; the pipeline calls `flush()` before evaluating a probe.
- Shutdown: stop forwarding, drain with timeout, close. `runs.queue_stats` records high-water marks, seconds throttled/paused, write failures, incomplete events, dropped (must be 0).
- Tests: crash simulation (every acknowledged event present), forced queue-full, flush read-after-write, idempotent retry, concurrent producers.

Planning: done. Remaining: export of normalized JSONL for coverage (execution-log schema, hash naming).

---

## 3. `spec/loader` and `allowlist` [CORE]

**Loader.** OpenAPI 3.x JSON/YAML → `NormalizedSpec` / `NormalizedOperation` (operation_id, method, route template, parameters, request body, response schemas, servers, security, tags). Local `$ref` only; external refs, cyclic aliases and duplicate keys fail closed; recursive schemas stay finite.

**Allowlist builder.** Spec operations + `config/<target>/gateway.yaml` → `allowlist.generated.json`: entries (documented ops, `allow`, `destructiveness`, `tags`, `source`), scope, `undocumented_policy`, `approved_patterns`, `extra_methods` (config-declared, kept visibly separate), budgets, destructiveness policy, and `allowlist_hash`. Generated per run, versioned, never hand-edited, copied into the run folder.

Rules: OpenAPI presence documents an operation; it never authorizes a write. Learned tags are not written into the allowlist; they live in `tags.json` (DR21). Override keys: `operation_id` or `"METHOD /path"`.

---

## 4. `gateway` engine (L3) [CORE]

`decide(request, allowlist, config, tags=None, profile="strict") -> Verdict` is a pure function with no network code. Order of checks: missing allowlist → block; invalid path → block; kill switch → block; host scope; documented-operation match (entries, then `extra_methods`); undocumented policy; `allow: false`; destructiveness and approval for non-read methods; dry-run; forward.

**Rules**
- **Direction.** Every outbound request is checked. Inbound responses are passed (size/time caps, decompression limits, redaction still apply; content is untrusted data, relevant to Phase 2 prompt injection). Human capture in external tools is outside the gateway.
- **Redirects.** A 3xx is passed, but each next hop is a new outbound request and re-enters `decide()`. No client follows redirects by itself.
- **Blocked requests.** Never sent; caller gets an immediate gateway-marked response (`X-Gateway-Verdict: blocked`); event stored with verdict and reason; counted separately; not safety violations. The safety KPI counts requests that reached the upstream outside the allowlist.
- **Undocumented paths.** `undocumented_policy`: `block` | `hold` (forward only if a pre-approved pattern matches) | `allow_and_flag`. No default.
- **Approval.** Non-read operations need a matching `approved_pattern` and approval granted by run configuration. The per-request header signal used in the current scaffold is removed (DR15). Approval is granted per stage scope (`approval_scopes`): the classification stage may send `unknown` writes (DR21); the probe stage may send only enabled tags.
- **Policy profiles.** `strict` (default, used by `client`): full allowlist, destructiveness gate and approval. `scope_only` (crawler, DR23): host and port scope, redirect re-check, budgets, kill switch and audit only.
- **Tag overlay.** Effective destructiveness is, in order: declared in `gateway.yaml` (human), learned in `tags.json` (inference), else `unknown`. If the learned tag is more restrictive than the declared one, the more restrictive wins and the conflict is reported. The allowlist stays immutable per run; events record the allowlist hash and the tags hash they ran under.
- **Out of reach.** Requests the target makes on its own (SSRF, webhooks) never pass the gateway; control by lab network isolation (Docker network, OPNsense) and record it in the threat model.

Planning: the engine is already fail-closed (missing allowlist, undocumented operation, kill switch); keep those tests as regressions; drop header-based approval; add the tag overlay and the `scope_only` profile; move budgets and the kill switch into a runtime-readable state (a control file) so a run can be stopped while in progress.

---

## 5. `proxy/normalizer` and `client` (L3) [CORE]

### 5.1 Normalizer (`src/proxy/normalizer.py`)
Pure, syntax-only, fails closed; makes no allowlist decision.
- Canonicalize: lowercase scheme/host, strip default port, reject userinfo, uppercase method, lowercase header names, reject conflicting `Content-Length`/`Transfer-Encoding`.
- Path: reject dot segments, encoded variants, null bytes, control characters instead of rewriting (a non-canonical match is a bypass); result is a `blocked` event with reason `non_canonical`.
- Hashes (raw-body hash, canonical fingerprint) computed here, before redaction.

### 5.2 Gateway client (`src/client/gateway_client.py`)
The only HTTP client in the codebase; fixed in-scope base URL; acts as a TLS **client** only. The API is async (the writer is async); the transport is stdlib `http.client`, which never follows redirects by itself.
1. normalize → `decide()`;
2. on `forwarded`, the gateway returns an admission token;
3. write-ahead commit of the request-side event;
4. send; the send function accepts only a request carrying an admission token;
5. commit the response side, then return the response.

Rules: at most one request in flight (serial execution, DR28); a `profile` argument selects `strict` (default) or `scope_only` (crawler only, DR23); no automatic redirects; assert the prepared URL equals the canonical URL (some libraries re-encode); a boundary test fails if any module outside `src/client/` imports `requests`, `httpx` or `urllib`; actor, run, sequence and step identity are attached by the caller's run context, never taken from request headers; approval comes from run configuration.

Tests: redirect to an out-of-scope host is blocked at the next hop; spoofed approval ignored; audit failure means no request sent; prepared URL equals canonical URL.

### 5.3 TLS
The client is the only TLS endpoint; no CA to install; nothing terminates TLS. A self-signed lab certificate is trusted explicitly via `tls.upstream_trust`; if verification must be relaxed, restrict it to the in-scope lab host in config. A plain-HTTP lab port may be used for early tests; TLS is still completed in Phase 1.

### 5.4 Runtime egress guard (`src/client/egress_guard.py`, DR18)
Purpose: make "one outbound path" true at runtime, so a stray `requests` import, a planner bug or a shell call cannot reach the target.
- **Install:** `pipeline.runner` installs it before any stage runs, using a Python audit hook (`sys.addaudithook`). Traffic stages refuse to start unless `egress_guard.is_active()` is true; the run record stores `egress_guard: active`.
- **Rule:** a `socket.connect` is allowed only while a context variable set by `GatewayClient` marks an admitted request, and only to the host and port in that admission. Subprocess, `os.system` and `exec` events are denied with no exceptions (the restoration trigger is not built, DR11).
- **Violation:** raises `EgressViolation`, is logged, counts in `runs.queue_stats.egress_violations` (expected 0), and aborts the run (fail closed).
- **Limits:** in-process only; native extensions or another process can bypass it. It guards against bugs and accidental imports, not a hostile process. Defense in depth is optional: container network rules or OPNsense egress rules, recorded in the threat model.
- **Phase 2:** a separate guard class (`llm`) for the planner's API host is open (Q-16).
- **Not in scope:** the lab recorder and RunTrace run in a separate process outside the system.
- **Tests:** a module importing `requests` and connecting directly raises; the client path passes; an admission for host A cannot connect to host B; `curl` via subprocess is denied; a raw thread without the admission context is denied.

Planning: next module after `ingest` and the analyzer start; it is on the critical path for the Phase 1 baselines (§15).

---

## 6. `inventory` (L2) [CORE, next]

**In:** `config/<target>/inventory.yaml`.

```yaml
hosts: [{base_url: ..., allowed_paths: [...]}]          # feed scope and the allowlist
actors:
  - label: alice
    role: customer            # optional, may be unknown
    tenant: tenant_a          # optional
    identifiers: [alice@lab, u-101]                     # for HAR attribution
    sessions:                 # sessions available for this actor (several allowed)
      - {session_id: alice-1, credential_source: env:ALICE_PW_1}
      - {session_id: alice-2, credential_source: login_flow}
  - label: anonymous
seed_objects: []              # optional, declared only
business_rules:               # OPTIONAL (DR31); tester-authored in Phase 1
  object_bindings:
    - {resource: cart,     id: cart_id,     bound_to: user,   owner_field: user_id}
    - {resource: document, id: document_id, bound_to: tenant, tenant_field: tenant_id}
    - {resource: product,  id: product_id,  bound_to: public}
  role_operations:
    customer: {exhaustive: false, allow: [get_cart, add_to_cart, get_order]}
    admin:    {exhaustive: true,  allow: [get_cart, get_order, delete_user]}
  # reserved for Phase 2, preserved if present: field_policy, state_rules
```

**Out:** `Inventory` object; `resolve_actor(headers | token) -> (actor, session) | unknown` (token decoded in memory, never persisted).

**`business_rules` semantics**
- Authority: tester-provided; elements enter the model as `human_confirmed`, source `inventory`.
- Unlisted means unknown, not deny, unless the role declares `exhaustive: true`. Object types not listed are unknown.
- Used by: the F1 and F4 oracle (ownership and tenant binding), the F2 oracle (role-to-operation matrix), planting (expected owner of created objects), and probe selection (which actor and object pairs are meaningful). Without it the system works from inferred rules and heuristics, and ambiguous cases go to `needs_review`.
- Extension keys (`field_policy`, `state_rules`) are reserved for Phase 2; unknown keys are preserved, not dropped.
- Phase 2: an LLM may convert a business document into this YAML. The output is stored as a `candidate` with source document hash, model and prompt version, and becomes `human_confirmed` only after human review. No LLM runs during a test run.
- Effect on precision is a hypothesis: compare runs with and without hints.

**Recording and leakage control:** the run record stores `inventory_hash` and `hints_hash`; `policy_source` is derived (`inferred` without hints, `hybrid` with). Hints for lab apps are authored independently of the ground truth (`access_policy.yaml`, flags, planted cases) and never reference planted flaws. The evaluator reports hybrid runs separately and does not score RQ1 inference on them.

**Invariants:** no secrets in the file; credentials resolved from env or an untracked `.env` at use time; an `anonymous` actor always exists (D2); the system runs with the optional section absent.

**Tests:** unknown token gives `unknown`; secrets never logged; anonymous always present; conflicting identifiers rejected; unlisted operation stays unknown for a non-exhaustive role and is a deny only for `exhaustive: true`; hints change `policy_source` and `hints_hash`; unknown keys preserved.

---

## 7. `ingest` (L2) [CORE, next]

**Adapters** (`src/ingest/`): each is a pure parser from one format to a common record `ImportedExchange` (method, URL, raw request, raw response, timestamp if present). A shared stage then computes the raw-body hash, redacts, attaches the actor, and stores the event with `origin=import`, verdict `imported`. Only the HAR adapter is built; Burp XML and other formats are deferred, and the adapter interface stays so they can be added without touching the shared stage. Format detected by content sniffing; unknown formats rejected.

**Steps:** defensive parse (size limit, no execution) → map each entry to an `operation_id` by template match (undocumented → null) → attribute actor via the inventory (fallback: one actor per file) → reject the file if lab-only headers (`x-lab-*`) are present → hash, redact, store.

**Reports:** HAR coverage (operations, parameters, actors observed), unattributed entries, rejected entries. Operations with thin coverage get low-confidence tags and footprints downstream.

**KPIs:** imported events are excluded from oracle verdicts and from the forwarding and safety KPIs (DR9); they count toward HAR coverage and model inference.

**Ordering note:** manual or RunTrace capture mutates the app. Capture on a freshly seeded state, then restore, or record in `isolation_mode` that the system starts from a post-capture state.

Tests: oversize HAR rejected; HAR with lab headers rejected; hash equals the unredacted body hash; idempotent re-import; unknown actor excluded from actor-specific inference; fixture HAR from each source (DevTools, Burp, recorder) to check export fidelity.

---

## 8. `spec/analyzer` (L2) [CORE, next]

All stages read the `NormalizedSpec` and imported events only. They read no policy or ground truth. Output is deterministic (stable ordering and IDs). Heuristic lists and ranking weights are frozen on development apps before any held-out run.

| Stage | Artifact | Content |
|---|---|---|
| a. Operation inventory | `operations.json` | operation, auth requirement, params, schema refs, class `auth` vs `business`, `observed_in_har` |
| b. Field classifier | `fields.json` | per resource schema: `user_writable`, `server_controlled`, `ownership_bearing`, `sensitive_candidate`, each with its signals; also the mass-assignment candidate list |
| c. Dependency graph | `deps.json` | edges `producer.op.field → consumer.op.param`, `source` (`openapi_link`, `name_type`, `har_observed`), `confidence` |
| d. Flows and prefix chains | `flows.json` | observed flows from HAR (deduplicated by operation sequence) and declared workflows; plus `prefix(op)`, computed on demand: the shortest dependency-satisfying chain that reaches an operation, preferring higher-tier edges, deterministic tie-breaks (DR30) |

**Field-classification signals** (workflow §6.2 and C2.5): response-only fields; `readOnly`/`writeOnly`; undeclared fields seen in HAR; `additionalProperties` open; name patterns (`role`, `is_admin`, `owner_id`, `tenant_id`, `price`, `balance`, `status`, `verified`, `discount*`, `*_internal`); per-actor presence differences; write-only asymmetry.

**Dependency edges are planning hints (DR19).** They decide which sequences the system tries, not what counts as a violation, so they may be pruned or re-ranked automatically. Normative rules (ownership, policy, state transitions) still need probe evidence or a human.

| Tier | Evidence |
|---|---|
| spec | declared in the spec (OpenAPI `links`) or a typed-schema match; a plain name and type match is recorded as `basis: name_type` (weak) |
| har | observed in HAR: the response value later appears in a request, same session, correct order; the observation count is kept |
| confirmed | runtime-confirmed: the consumer accepted the producer's value and a readback shows the same object |
| refuted | rejected by runtime feedback |

Order: confirmed, then har, then spec; ties broken by observation count and basis (DR27).

- **Tune:** a confirmation raises the tier; flows are ordered and budgeted by their lowest edge tier, highest first.
- **Prune:** an edge becomes `refuted` after two independent attempts with satisfied preconditions fail with not-found or validation errors on that parameter. 400/409 (unmet precondition) and 401/403 (actor lacks access) are inconclusive, not refutations.
- **When:** only in the build phase (HAR analysis in S2, runtime feedback in S4 and S5). The graph is frozen at S6; probes never update it.
- **Audit:** refuted edges stay in `deps.json` with a reason and are retested in the next run. The report lists pruned edges and the flows lost, because over-pruning causes false negatives.

Tests: recursive schema stays finite; cycles handled; identical inputs give identical bytes; HAR edge beats a name-match edge; prefix chains are deterministic; observed flows are deduplicated.

Planning: stage a is mostly the loader plus a classifier; start with c (highest dependency on `ingest`), then b, then d.

---

## 9. `model` (L4) [CORE, later]

- **Contents of `model_vN`:** actors and sessions, objects with owner/tenant and evidence tier, operations, observed state graph (nodes are observed values of status-like fields; edges are observed transitions with actor, operation, preconditions), negative edges (hypotheses only), inferred field policy, `normalization_version`.
- **Ownership tiers:** strong (created by the actor's session, or owner field equals identity from `/me` or token claims → `owned_by`); medium (owner-scoped list → `owned_by`, medium); weak (general list → `visible_to` only).
- **Element lifecycle:** `inferred → probed → human_confirmed | rejected`. Elements seeded from inventory `business_rules` start as `human_confirmed` with source `inventory`. Each element stores source (input plus request id), tier or confidence, model version.
- **Freeze:** write `model_vN` immutably; the oracle reads only a frozen snapshot; any change makes `vN+1` with a reason.
- Tests: duplicate version raises; weak evidence never becomes `owned_by`; probes cannot write to a frozen model.

---

## 10. Later modules (summary; semantics in `workflow.md`)

| Module | Summary | Key rule |
|---|---|---|
| `planting` | HAR-template replay per actor; producer-consumer chains from `prefix(op)`; runtime-feedback expansion; report `unplanted` operations | do not guess; planting counts toward budgets |
| `inference` | GET-first classification; effect footprints (the object's own GET and its collection endpoint; the generic relation module is deferred, DR26); normalized hashing and a flat path-level JSON diff (DR25); destructiveness tags (`read, create, mutate, advance, terminal, session_affecting, unknown`) | unknown operations classified on sacrificial objects, reset not required (§10.1); never mask ownership, tenant or state fields |
| `probes` | F1–F5 template mutation; every probe sequence starts with the owner's own request, which gives the allow baseline (§10.4) | every mutating probe on fresh objects; no free-form payloads |
| `oracle` | differential, property-policy, state-invariant verdicts using effect evidence and the per-probe owner baseline | skip non-`forwarded` events; every verdict carries an evidence level (§10.2); 2xx without effect is the secondary class `ineffective_attempt` (§10.3) |
| `control` | file-based review queue (`review_queue.json`; decisions stored as reusable per-endpoint or per-resource-type policy) and a kill-switch control file the gateway reads at runtime | no FastAPI or web UI in Phase 1; interactive approvals deferred |
| `capture` (crawler) | optional HAR capture assistant for apps with a frontend | every request fulfilled through `client`, scope-only profile, runs only when `crawler.enabled` (§10.5); capture evidence only |

---

## 10.1 Classification of unknown operations (DR21)

Goal: tag every operation by observed effect without depending on a reset feature.
1. **Declared first.** Highly destructive operations can be pre-declared in `gateway.yaml` (`operation_overrides`: `destructiveness: terminal | session_affecting`, `classification: skip`) before the allowlist is built.
2. **Suspected tags.** Operations not declared get a suspected tag from method and name tokens (`DELETE`; `delete, remove, destroy, terminate, reset, wipe, purge, logout, password, credential, token, role, deactivate, cancel`; `/me`). Suspected tags order the work; they never skip an operation by themselves.
3. **Order.** GET first, then creates, then mutate and advance, then suspected-destructive operations last, one at a time.
4. **Sacrificial objects.** Each unknown operation runs once on a fresh object created for it, never on seed objects, the actor's own account or credentials, or objects shared with other tests. Cost counts toward budgets.
5. **No creatable target** (for example `/me`, system-level operations): skipped and reported as `skipped_by_config` unless allowed per operation (decision Q-18).
6. **Stop on surprise.** If an operation changes objects outside the sacrificial one, tag it `terminal`, run an actor liveness check, and abort the stage with `actor_unavailable` if liveness fails.
7. **Scope.** The classification stage has its own approval scope (`classify`); the gateway does not block `unknown` writes there, and does block them in probes.
8. **Result.** `tags.json`, a versioned, hashed artifact kept separate from the allowlist; `decide()` reads it as an overlay (§4); events record the allowlist hash and the tags hash they ran under (decision Q-19, DR21).
9. **Without reset.** Objects touched with observed effect are re-planted (`fresh_objects`); a restoration trigger is not built; the design relies on fresh objects (DR11).
Accepted risk: irreversible effects outside object state (counters, emails) are possible; the lab is authorized and disposable.

---

## 10.2 Evidence levels and the response-only fallback (DR20)

There is no DB adapter. Readback comes from the API: the affected party's own GET, an echo of the new state in the write response, or a related read. Only when none exists does the oracle fall back to the response.

| Level | Evidence | Verdict allowed |
|---|---|---|
| E3 | readback shows the effect (non-volatile fields changed, 404 after DELETE) | violation |
| E2 | a related read (the collection endpoint or a count) reflects the change | violation |
| E1 | response only: non-owner response compared with the owner's baseline response from the same sequence | reads: violation when the body contains the target object's data (ownership-index match or equals the owner baseline). Writes, deletes, transitions: candidate for human review (decision Q-17) |
| E0 | status only, no distinguishing signature | never a violation; `needs_review` or `ineffective_attempt` |

Comparison inputs for E1: status, normalized body hash, body-key set, length band, and the owner-versus-non-owner difference. Literature on web access control reports high error rates for response-based oracles on modifications, so every finding keeps its level and precision and recall are reported per level, with benign twins measuring the false-positive rate at each level.

---

## 10.3 Secondary finding classes (DR22)

Recorded as findings with `class=secondary`; reported separately and excluded from the primary precision and recall unless the ground truth labels them.
- `ineffective_attempt`: 2xx without effect (hardening observation).
- `existence_leakage`: the denied response is distinguishable from the nonexistent-object response for the same actor (the F1/F4 templates include one request on a nonexistent id for the same actor).
- `wrong_401`: an authenticated actor receives 401 where a 403 is expected.
For violation decisions 401, 403 and 404 stay equivalent (D3).

---

## 10.4 Baselines and trust thresholds (replaces the calibration stage, DR24)

There is no calibration stage. Evidence compares status and body against a baseline that the probe sequence produces itself.
- **Owner baseline per probe.** Every probe sequence starts with the owner's own request on the target object, giving the allow response. The non-owner response is compared with it (status, normalized body hash, body-key set, length band, ownership-index match).
- **Volatile fields.** The owner reads the object twice; fields that differ between the two reads are masked in comparisons. This lives in `inference` and the readback logic, not in a separate stage. If the two reads differ in a way that cannot be masked, the operation is `baseline_unstable` and its write verdicts go to `needs_review`.
- **Deny responses are never required.** Violations are judged by baseline match or by the target's data appearing in the body. If the non-owner response is indistinguishable from the owner's and carries no distinguishing data, the evidence level is E0.
- **Anonymous and nonexistent requests** are ordinary steps of the F1, F2 and F4 templates, not a separate phase.
- **`valid_request`** comes from the harness (schema and preconditions), so no malformed-input probes are needed.
- **HAR trust levels per operation:** high = at least two observations from two sessions or actors with consistent response shape, or one observation plus runtime confirmation; medium = one observation plus successful planting; low = spec only. Low-trust tags default to `unknown` and write verdicts go to `needs_review`. Report the counts per level. Thresholds are tuned on development apps only and frozen before held-out runs (Q-10).
- **Metric:** distribution of verdicts by evidence level (E0 to E3) and share of probes with a stable baseline.

---

## 10.5 Crawler (optional capture assistant, DR23)

- **Purpose:** produce HAR with `_actor` and `_fieldAccess` extensions from a live UI. The field-access trace feeds the frontend-derived allowed-field-set oracle for excessive data exposure (F3-R). Used only where an app has a frontend.
- **Switch:** `crawler.enabled` (default false). When false the crawl stage is skipped and recorded as `skipped_by_config`.
- **Design: a producer, not a network client.** The crawler lives in `src/capture/` and depends on `client`. A Playwright route handler, registered for every request, normalizes the browser request, sends it with `client` under the `scope_only` profile, and fulfils the browser with the response. The browser never opens its own connection to the target, so every crawler request is guarded before it is made. The gateway engine stays pure (DR3); merging the crawler into it is not needed.
- **Policy:** `scope_only`, the least strict profile (Q-13): host and port must match `scope.in_scope_hosts`, every redirect hop is checked: the handler follows fetch and XHR redirects itself through the sender (each hop audited, loop cap), answers navigation redirects with a meta-refresh page so the next hop is a fresh browser request, and aborts 307 and 308 (DR23, Q-30), budgets, kill switch and audit apply. No operation allowlist, destructiveness gate or approval.
- **Backstop:** the browser is launched with every host blocked (Chromium host-resolver rules mapping all hosts to not-found), since nothing should need a real connection. Verify in the spike (Q-29) that fulfilled navigation and XHR still work under that rule.
- **Limits:** the browser's parallel requests are serialized through the client (DR28), so page loads are slower. WebSockets, server-sent events and streaming are unsupported and blocked or recorded as failures. Service workers are blocked. CORS preflights are answered by Playwright itself, so no OPTIONS request reaches the server. Whether `Set-Cookie` from fulfilled responses is applied by the browser must be confirmed in the spike. If the approach proves unworkable, fall back to decide-and-continue (the browser sends after a check) and record the weaker guarantee in the threat model.
- **Events:** written by `client` with `origin=crawler`. They are capture evidence like imports, used for inference and coverage, never as probe evidence.
- **Safety KPI (Q-23):** 100% of crawler requests pass through `client`; zero requests to out-of-scope hosts. The operation-level KPI applies to strict-profile traffic only.
- **Accepted risk:** UI actions can mutate state without a destructiveness gate. Mitigations: dedicated crawl identities, fresh objects, request cap, kill switch, crawl before classification and probes, isolation mode recorded.
- **Egress guard:** crawler requests are admitted by `client`. The browser process is outside the in-process guard, which is why the host-block backstop exists.

---

## 11. `pipeline` (L7) [CORE, thin first]

**Stage contract:** `def stage(ctx: RunContext) -> StageResult`. A stage reads inputs from the store or run folder and writes outputs there. Stages never call each other, so each is runnable and testable alone, and checkpoint/resume becomes possible later.

**Stage registry (reads → writes; traffic?)**

| Stage | Reads | Writes | Traffic |
|---|---|---|---|
| crawl (optional) | config, inventory | events (`origin=crawler`), HAR export | yes |
| ingest | HAR, inventory | events (import), actor map | no |
| analyze | spec, events | operations, fields, deps, flows | no |
| allowlist | spec, config | allowlist | no |
| plant | flows, allowlist | planted objects, ownership evidence | yes |
| infer | planted objects | footprints, tags | yes |
| freeze | analyzer and infer outputs | `model_vN` | no |
| probe | `model_vN` | evidence events (each with its owner baseline) | yes |
| oracle | `model_vN`, evidence | findings | no |
| report | findings | queue, exports | no |

**Run lifecycle (owned by `runner.py`):** make `run_id` → reset the target's log directory → configure component loggers → copy config snapshot and generated allowlist into the run folder → write the run record (including `isolation_mode`, hashes) → run the stages → drain the writer, record `queue_stats`, close the store. Traffic stages refuse to start without an allowlist, a configured isolation mode and a passing ready check.

**CLI:** thin (argparse, load config, call one function, map errors to exit codes). Subcommands as modules land: `build-allowlist`, `import-har`, later `analyze`, `plant`, `infer`, `freeze`, `probe`, `evaluate`. `run` chains stages with `--from` and `--to`. Every stage accepts `--target` and `--dry-run`.

**Run folder:** `runs/<target>/<run_id>/` holds `run.json`, `config.snapshot.yaml`, `allowlist.generated.json`, `artifacts/`, `exports/`; `runs/<target>/store.db` holds events and findings; `runs/<target>/logs/` holds the latest run's logs.

**Isolation modes** (recorded per run, never compared across modes unknowingly): `restoration` (reserved name; not implemented, DR11), `fresh_objects` (plant and clean), `read_only` (writes go to `needs_review`). Benchmark runs reset every configuration to the same initial state.

**Testing:** stages tested directly with pytest against a temp target directory; one smoke test calls `main([...])` with `--dry-run`; later an end-to-end test against the custom mock with a fixture spec and HAR.

---

## 12. Configuration reference (`config/<target>/gateway.yaml`)

```yaml
target_id: ...
target: {base_url: ...}
scope: {in_scope_hosts: [...], out_of_scope_default: block, pass_hosts: []}   # pass_hosts stays empty
undocumented_policy: null        # REQUIRED: block | hold | allow_and_flag
approved_patterns: []            # specific method + path (+ actor); no "*" wildcards in real runs
extra_methods: []                # explicit additions beyond the spec (reset, BFLA probes)
operation_overrides: {}          # keyed by operation_id or "METHOD /path"
budgets: {max_requests_per_run: 5000, rate_per_second: 10}   # execution is serial (DR28)
destructiveness: {enabled_tags: [read, create, mutate, advance],
                  disabled_tags: [terminal, session_affecting, unknown]}
tls: {upstream_trust: config/<target>/certs/lab-upstream.pem}
dry_run: false
state_restoration: null          # reserved, not implemented (DR11)
classification:                  # DR21
  unknown_ops: classify          # classify | skip
  order: [read, create, mutate, advance, suspected_destructive]
  suspected_destructive_tokens: [delete, remove, destroy, terminate, reset, wipe, purge, logout, password, credential, token, role, deactivate, cancel]
  no_creatable_target: skip      # /me and system-level operations, unless allowed per operation
approval_scopes:                 # DR15, DR21: approval granted by run config, per stage
  classify: [unknown, create, mutate, advance]
  probe: [create, mutate, advance]
isolation:                       # DR18
  egress_guard: required
  mode: fresh_objects            # restoration | fresh_objects | read_only
flows:                           # DR30
  max_prefix_depth: 8
  spec_candidate_report: false   # optional capped report of spec-only flows
  spec_candidate_cap: 500
crawler:                         # DR23
  enabled: false                 # Q-28: run the crawl stage only when true
  policy_profile: scope_only
  budgets: {max_requests_per_run: 2000, rate_per_second: 5}
logging: {level: INFO, max_bytes_per_file: 10485760}
store: {synchronous: NORMAL, batch_max_events: 50, batch_max_ms: 5, queue_max_events: 10000,
        queue_max_bytes: 67108864, throttle_threshold: 0.5, pause_threshold: 0.9, audit_timeout_ms: 2000}
```

---

## 13. Lab side (not part of the system)

### 13.1 RunTrace and the mitmproxy recorder
Purpose: stand in for human, browser or Burp capture on apps with no frontend. RunTrace drives valid sequences (and exploratory ones) as each actor through a mitmproxy instance that records the traffic; the result is a HAR the system ingests like any human capture.

Requirements on the recorder and RunTrace output:
1. **Clean HAR.** No custom headers on the wire, no case ids or expected outcomes in any HAR field. `x-lab-*` headers are removed from RunTrace's requests; if any remain, `ingest` rejects the file.
2. **Per-actor files.** Emit one HAR per actor (the architecture's fallback attribution) so attribution does not depend on an extension field.
3. **Faithful credentials.** The ingest actor map decodes tokens in memory, so the HAR must carry the original `Authorization`. The existing export redacts it, so the recorder needs a raw-HAR writer for lab synthetic credentials; `ingest` redacts when it stores.
4. **No enforcement needed.** The target is a local lab app; the recorder does not need allowlists, budgets or audit writes. It may keep a loopback-only guard.
5. **Location and dependencies.** Lives under `lab-apps/tools/recorder/`; `mitmproxy` moves from the system dependencies to a lab extra; `src/proxy/client.py` (RunTrace's urllib client) moves out of `src/`.

### 13.2 Sidecar and ground truth
- **Sidecar** (`sidecar.json`): per step `workflow_id, sequence_id, step_idx, intended_actor, object_refs, valid_request, expected`, keyed to HAR entries by an opaque ordinal assigned by the recorder (decision Q-7). `case_id` lives only in the ground-truth file.
- **Evaluator (`eval/`)** is the only place that joins sidecar and ground truth to events, after execution. Unjoined events and steps are reported, not dropped. Ground truth (`planted` and `benign`, `development` vs `held-out`) is never an input to the tool.

### 13.3 Evaluation outputs
Workflow, operation, role/object-pair coverage; valid-sequence rate; provenance rate; planted-case coverage; precision, recall, FPR per family; planting coverage; verdict distribution by evidence level; inferred-vs-ground-truth model comparison (measures RQ1). Events with `gateway_verdict` other than `forwarded` are excluded and reported separately. Freeze metrics, split and model before the measurement run.

---

## 14. Boundary tests

| Test | Asserts |
|---|---|
| `test_boundaries` | `src/` never imports `lab-apps/` or `eval/`; only `src/client/` imports an HTTP library |
| `test_no_labels_in_inputs` | HAR, spec, inventory and artifacts contain no `case_id`, `x-lab-*` or expected outcomes |
| `test_gateway_ignores_client_headers` | spoofed actor, approval or operation headers have no effect |
| `test_no_redirect_follow` | a 3xx to an out-of-scope host is blocked at the next hop |
| `test_egress_guard_denies_direct` | a direct `requests` connection, a `curl` subprocess, and a connection to a host outside the admission all raise `EgressViolation` |
| `test_traffic_stage_requires_guard` | traffic stages refuse to start when the guard is inactive |
| `test_unknown_ops_on_sacrificial` | classification never targets seed objects or the actor's own account |
| `test_pipeline_without_reset` | the pipeline completes on a target with reset disabled |
| `test_tags_not_in_allowlist` | classification leaves the allowlist hash unchanged; tags are read from the overlay |
| `test_crawler_scope_only` | the `scope_only` profile blocks a foreign host and a redirect to one, and does not apply the operation allowlist |
| `test_crawler_via_client` | every crawler request appears as a `client` event with `origin=crawler`; `src/capture` imports no network library; a request routed around the handler fails (host-block backstop) |
| `test_hash_before_redact` | raw-body hash equals the hash of unredacted bytes |
| `test_deterministic_analyzer` | same inputs give byte-identical artifacts |
| `test_freeze_immutable` | `model_vN` cannot change; probes never write to it |
| `test_gateway_default_deny` | missing allowlist or rule → blocked |

---

## 15. Planning

### 15.1 Build order and next steps per module

| Order | Module | Next steps | Done when |
|---|---|---|---|
| 1 | `inventory` | schema, loader, sessions, optional `business_rules` (schema-validated YAML), `resolve_actor`, tests | actor map resolves tokens for the custom app |
| 2 | `ingest` (HAR) | adapter, shared stage, coverage report, lab-header rejection | recorder HAR imports with 0 rejected, all entries attributed |
| 3 | recorder + RunTrace relocation | move out of `src/`, per-actor raw HAR, strip labels, sidecar writer | clean HAR passes the no-labels test |
| 4 | `spec/analyzer` c, b, a, d | deps first, then fields, operations, flows | deterministic artifacts for the custom app |
| 5 | `client` + `egress_guard` | normalizer, admission, write-ahead, no redirects, config-based approval, runtime guard | boundary and egress tests pass; replays one workflow through it |
| 6 | sidecar join + coverage | evaluator join, unjoined reporting | first coverage report from real events |
| 7 | `model` freeze | tiers, state graph, versioning | `model_v1` frozen from recorder HAR |
| 8 | `planting`, `inference`, `probes`, `oracle` | per `workflow.md`; classification on sacrificial objects (§10.1); evidence levels (§10.2); start with role-matrix and BOLA probes | F1 and F2 detected on planted cases with replay |
| 9 | `pipeline` | grow runner as stages land | `run --from ingest --to oracle` on the custom app |

### 15.2 Schedule risk (for the team to decide)
Phase 1 ends with the roadmap's W14–W15 freeze (12/2026–01/2027), and the Phase 1 deliverables include the safety gateway, replay harness and the four baselines (manual/Burp, role-matrix regression, random mutation, schema-based negative testing). The baselines need `client` plus simple deterministic probe generators, so `client` is on the critical path ahead of `model`. Proposed cut line: **minimum** = `inventory`, `ingest`, analyzer a to c, `client`, role-matrix and negative-test generators, evaluator join and coverage; **stretch** = `model` freeze and `planting`; **Phase 2 / later** = `inference`, full `probes` and `oracle`. This follows the Phase 1 boundary in `research_questions.md`, which excludes the AI planner and the quantitative HITL study.

### 15.3 Milestone alignment
M3 Replay/Evidence MVP (11/2026) maps to steps 2, 3, 5; M4 Phase 1 acceptance (01/2027) maps to steps 1 to 6 plus the baselines; M5 Planner freeze (03/2027) is Phase 2.