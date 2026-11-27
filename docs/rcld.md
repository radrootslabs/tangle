# Tangle v1 MVP implementation RCLD

Record `TANGLE-V1-MVP-001`. The owner approved the complete rebased scope after
review of the 26-file `tangle_v1_mvp_handoff` packet. Source packet SHA-256
`98fb172aecaed342a76a48698bc1b0611941caf6530f59ac83b8c8c0e7fddd22`.
The packet supplies the original requirement IDs and step order. This record
governs implementation and acceptance. The project coordinator's ordinary
tracker owns live status and dependencies.

## Baseline and boundaries

- The independent Tangle source owner implements standalone relay behavior.
  Start from `e5443b50d7100d51739c4c8fd66de1634b66f48a` with Pocket pinned to
  `d24cf774a31978cf83d2b7289a618d3959bcc645`, Rust 1.99.0 and edition 2024.
  Preserve AGPL-3.0-or-later, the native crate graph and forge-agnostic validation.
- The current standalone CLI already rejects the old server-shaped config.
  Reuse the host config and tenant directory, typed identities, Host registry,
  Pocket-native core, per-runtime event bus and limiter, group projection/outbox,
  connection-local AUTH, and existing tests. The candidate must pass the
  ordinary one-tenant regression contract as well as multi-tenant acceptance.
- Runtime config remains static strict JSON. Keep the existing host and tenant
  field conventions and document the breaking additions below with matching
  examples and schemas. The packet's illustrative field names and Rust 1.92
  do not replace the selected contracts. Keep the neutral embeddable runtime and
  hooks. Coordinate a typed downstream config cutover before retiring the
  remaining legacy-shaped JSON parser or its example.
- Independent consumers own their config adapters, private product policy,
  qualification runs and immutable dependency adoption. A consumer pass is
  evidence only for its own pinned inputs. Release verification does not
  authorize publication, new production listeners, real store adoption or
  deployment.
- Retain NONGOAL-001–007. Serve no legacy standalone config or
  default tenant, shared Pocket store, dynamic reload, enabled negentropy, REST
  management, Blossom, LiveKit, push, NIP-86, wallet/account custody, signature
  stripping or physical erasure guarantees. Keep the existing group write
  ordering and unsupported-search wire behavior.

## Required behavior

| Requirement IDs | Acceptance boundary |
| --- | --- |
| GOAL-001, GOAL-002, CAP-001, CAP-002, AC-001–005, AC-CONFIG-001–004, AC-ROUTE-001–004, SEC-001, SEC-002, SEC-011 | Validate config and readiness before public serving. Resolve one canonical authority before NIP-11 or WebSocket. Unknown and inactive hosts return 404. Missing, ambiguous or invalid authority fails closed. Reject legacy config, unknown and duplicate fields and duplicate effective identities. |
| CAP-003–007, GOAL-003, GOAL-004, AC-006–013, AC-STORAGE-001–002, AC-GROUP-001–003, SEC-003–007 | Give each active tenant a unique ID, schema, host, URL, relay public key and exclusive Pocket store. Bind populated storage to its identity. Each tenant owns its AUTH realm, NIP-11, event bus, signing, groups, and COUNT and HLL policy. Identical event IDs and group IDs remain independent, including after recovery. |
| CAP-008, GOAL-005, AC-015–016, AC-PERF-001–002, SEC-009–010, SEC-012 | Bound the host, tenant and connection resources. Expose truthful readiness and bounded operator metrics. Treat private event content, client-supplied identifiers, invite codes, and relay secrets as sensitive. Demonstrate at least 20,000 simultaneously registered subscriptions through the serving binary. |
| CAP-009, GOAL-006, AC-014, AC-STORAGE-003, SEC-008 | Provide offline tenant backup, clean restore and logical JSONL export. Scope files, manifests and access to the selected tenant. Include generated events and preserve exact signed event identity. Reject unsafe paths and corrupt, incomplete or foreign bundles. |
| CAP-010, AC-017–018 | Pass locked full workspace checks and independent binary conformance. Separate reports for functional acceptance and measured capacity. |

## Sequence

Each RCLD is an ordered acceptance checkpoint. Existing code and tests are
identified as present, not accepted against the new candidate. Keep one
implementation issue active. At every checkpoint take the nearest repository
instructions and route mutating checks through the admitted Extbuild profile.
Run the affected format, compile, lint and test checks before calling a slice
green. Preserve all required release checks at TANGLE-10.

| Checkpoint | Handoff steps | Implementation and evidence |
| --- | --- | --- |
| TANGLE-00 — Baseline and authority | 1–2 | Freeze Git, dependency, toolchain and fixture identities. Adopt the requirement map and check the existing tenancy source guard. Record the standalone and embedded consumers, historical evidence and any baseline red checks. Keep the existing governing directives and add a pointer to this record. |
| TANGLE-01 — Config and identity | 3–11 | Retain the strict typed config loader and CLI. Add one tenant-owned relay identity used for `self` and group signing, including a `self` identity for tenants with groups disabled. Check canonical URL against the effective authority and group realm. Resolve relative store paths against the configuration base. Detect canonical aliases and overlaps, including missing leaves through existing ancestors. Check duplicates, inactive validity, malformed JSON and redacted diagnostics without opening stores. Make examples and schema agree with the public parser. |
| TANGLE-02 — Host lifecycle | 12–16 | Retain the neutral inner runtime, active-only registry and pre-bind readiness checks. Make configured startup concurrency effective and bounded, including cleanup if one open or bind fails. Wire supported process termination signals into the existing shutdown path. Prove admission stops, sessions drain, and every opened store gets a sync attempt even when another fails. |
| TANGLE-03 — HTTP, NIP-11 and AUTH | 17–21 | Resolve effective authority before relay dispatch and reject ambiguous or malformed authority. Direct Host is the default. Test the disabled forwarded-header path; a forwarded deployment requires explicit trust-policy acceptance. Derive validated tenant NIP-11 and session realm from the registry. Verify independent failures for wrong AUTH relay and wrong challenge without persisting or fanning out AUTH. Keep authority and content negotiation distinct at the proxy/cache boundary. |
| TANGLE-04 — Capacity and operations | 22–26 | Keep tenant-local event buses and rate limiters. Add active tenant and aggregate tenant subscription limits, bounded limiter key lifetime and inventory, and transport frame/message bounds. Reserve host and tenant permits before expensive admission work and check cleanup on failed, replaced and closed subscriptions. Expose operator-only host totals and tenant-labeled readiness and workload metrics, including failed tenants, HLL suppression and outbox/backpressure. Keep label cardinality bounded and verify redaction. |
| TANGLE-05 — Pocket and group isolation | 27–30 | Put exclusive store authority around serving and the offline operations introduced next. Validate the persisted tenant ID, schema, relay URL and public key before admitting a store. Define explicit offline adoption for previously unbound stores with recoverable preimages. Exercise same event and group IDs through restart, member/admin policy, generated signatures and outbox recovery, deletion and exact COUNT/HLL screening using two independent stores. |
| TANGLE-06 — Backup, restore and export | 31–37 | Keep the tenant CLI list and offline commands. Reject inactive selections and live store admission. Verify manifest identity, version, canonical paths and exact checksummed membership before publishing backups or restores. Stage on the same filesystem, refuse overwrite, verify Pocket and group state, and clean failed staging. Stream JSONL with a bounded reader and publish a verified manifest. Bind backup, restore and export evidence to one tenant and prove serving the restored state over the wire. Defer optional JSONL import. Maintain the separate embeddable portable backup contract. |
| TANGLE-07 — Binary acceptance and API cutover | 38–40 | Extend existing HTTP and WebSocket tests with a real subprocess covering CLI validation, unknown and inactive hosts, tenant-isolated lifecycle and shutdown. Inventory the remaining server-shaped parser and production consumers. Qualify the typed replacement in the affected downstream owner before removing the old parser and example. Keep wire and supported hook behavior intact. |
| TANGLE-08 — Independent conformance | 41 | Qualify the independent black-box runner against the built binary and synthetic two-tenant environments. Cover Host/NIP-11, AUTH, same event and group IDs, exact COUNT/HLL, fanout and backup/export/restore boundaries. Invoke the binary and use HTTP/WebSocket or temporary files. Keep the runner independent of Tangle crate imports. |
| TANGLE-09 — Measured capacity | 42–43 | Retain the core fanout microbenchmark. Add a real binary smoke profile and full WebSocket profile. Use at least ten tenants, 20,000 registered simultaneous subscriptions and at least 2,000 in the busiest tenant. Exercise 1%, 10%, and 100% fanout, slow subscribers and neighbor isolation. Measure P50/P95/P99, registration counts, RSS, descriptors, tasks, queue pressure and disconnects. Track startup/store-open scale and offline backup/export throughput on disposable fixtures. Bind reports to source, binary, config, workload and actual hardware. |
| TANGLE-10 — Release qualification | 44–45 | From a clean candidate run routed `cargo fmt --all -- --check`, locked workspace all-target check, tests and Clippy with warnings denied. Run the repository release ladder through Nix where available and record the equivalent explicit commands otherwise. Check all original requirements and proof of one-tenant behavior, isolation, failure cleanup, independent conformance and measured target capacity. Distinguish measured evidence from deployment authority. |

### Source and test entry points

| Checkpoints | Existing implementation and verification anchors |
| --- | --- |
| TANGLE-00–01 | `crates/tangle/tests/source_invariant.rs`, `crates/tangle_runtime/src/{config,tenant}.rs`, CLI parsing and dispatch in `crates/tangle/src/{lib,main}.rs`, and host/tenant examples under `config/`. |
| TANGLE-02–04 | `crates/tangle_runtime/src/{host,runtime,server,nip11,session,event_bus,resource_limits,rate_limits,ops}.rs`, `src/relay/auth.rs` in the same crate, and `tests/{base_relay_v2,tenant_isolation,ops_truthfulness}.rs`. |
| TANGLE-05–06 | The runtime's Pocket open and sync path, `src/{groups,backup,export,portable_backup}.rs`, group signing and persisted state in `crates/tangle_groups`, and tenant isolation and recovery cases in the runtime integration suite. |
| TANGLE-07–08 | `crates/tangle/tests/version.rs`, runtime server and isolation tests, `parse_base_relay_runtime_config_json` in `crates/tangle_runtime/src/config.rs`, `config/tangle.example.json`, and the independently owned runner. |
| TANGLE-09–10 | `crates/tangle_bench`, `crates/tangle/tests/release_acceptance.rs`, and `flake.nix`. Preserve the core benchmark report's scope and attach separate binary and external-runner artifacts. |

### Interface and measurement contracts

- **Public relay.** Keep `/` as the relay endpoint. A GET with
  `Accept: application/nostr+json` returns the selected tenant's NIP-11.
  A WebSocket upgrade with the `nostr` subprotocol runs `EVENT`, `REQ`,
  `COUNT`, `CLOSE`, and `AUTH` in that tenant. Keep disabled negentropy
  storage-free and return `CLOSED unsupported` for unsupported search. Smoke
  tests must distinguish Host routing from HTTP content negotiation.
- **Operator surface.** Validate readiness after binding and while draining.
  Observable readiness requires the tenant's store, applicable group and
  outbox recovery, event bus, and ability to admit a session. Preserve host
  configured, active, inactive, and failed tenant totals plus global connections
  and subscriptions. Expose tenant connections, subscriptions, stored events,
  query and COUNT requests, redactions, HLL suppression by reason, outbox depth,
  store bytes, and bus lag and receivers through the operator boundary. Use
  `tenant_id` for tenant identity. Do not add labels derived from event IDs,
  group IDs, public keys, contents, or secrets.
- **Offline commands.** Preserve `run --config`, `config validate --config`,
  `config inspect --config … --redacted` and `tenant list --config`. Keep
  per-tenant `backup --output`, `restore --input --target-data-dir`, and
  `export --output` under `tenant`, all with `--config` and `--tenant`.
  Default backups exclude secrets. Any inclusion of secrets requires explicit
  opt-in and operator-controlled storage. Keep private events in authorized export
  artifacts only and redact them from logs. Restore a verified clean target.
- **Benchmarks.** Identify reports by BENCH-001 through BENCH-004. Measure
  start-up with ten stores and also 100 if the intended tenant count requires
  it. Measure 20,000 active subscriptions at the required tenant distribution
  and fanout selectivities. Drive a busy tenant while observing a neighbor's
  subscriptions, latency and resources. Measure offline backup and export using
  one tenant with one million synthetic events, including throughput, output
  size and checksum validation time. Record effective limits with the workload.

### Qualification inputs

- **A.1 — Owner and configuration.** Resolved for planning. Keep the independent
  source owner at the selected revision and the strict JSON host/tenant contract.
  The supported command sequence must agree with its schemas and examples. A
  clean, authorized source checkout and Extbuild admission are required for
  implementation.
- **A.2 — Network and retained stores.** Direct Host is selected for local and
  MVP proof. An actual forwarded deployment requires its authority/peer
  contract, including untrusted, malformed and conflicting headers. Existing
  store adoption requires the operator inventory and offline window. Neither
  input gates synthetic local work.
- **A.3 — Independent conformance.** Use the private integration owner for the
  external process/HTTP/WebSocket runner. This approval selects the full
  qualification lane. Keep it separate from the standalone release package.
- **A.4 — Target capacity.** Actual hardware, workload window, and release
  thresholds must be recorded before claiming target capacity. The packet
  proposes P95 publish-to-enqueue under 1 second for 1% fanout and under 5
  seconds for 100% fanout. Measure and report on available hardware while the
  target designation is pending. Require no cross-tenant delivery and bounded
  resources independently of machine-specific latency.

## Recovery and release evidence

Use disposable synthetic stores for qualification. Before touching any retained
store, obtain its explicit ownership manifest, verified offline backup, and
selected maintenance window. Stage any restore beside its destination and
publish only after validation. Preserve the preimage and stop on ambiguity or
ownership mismatch. A checksum proves content integrity. Tenant identity and
an operator-selected artifact establish which verified bytes may be restored.

Retain exact source commit, dependency lock, toolchain, command, fixtures,
platform, configuration and binary digest for each accepted behavior. Changes
to those inputs require affected requalification. Preserve separate reports for
standalone functional acceptance, independent conformance, and target capacity.

### TANGLE-00 baseline evidence

- Baseline source `e5443b50d7100d51739c4c8fd66de1634b66f48a`. `Cargo.lock`
  SHA-256 `3c5e989ccc97fbc79d15c2b5eaa6c868e3faccf2cfbcb2ab4d0351eeaf8a137c`.
  Rust `1.99.0`, compiler `b940084d7eb6a299eb4bfeb8e34901bc051e7ac4`,
  `aarch64-apple-darwin`. The untouched `config/` Git tree is
  `cf0b71b78ee677488ce923b929662a200d6ebe7c`.
- The standalone command loads the host config and tenant directory through
  `load_tangle_host_runtime_config`. The core benchmark and runtime tests still
  call `parse_base_relay_runtime_config_json`. An independently owned embedded
  relay also calls that parser. Treat it as a typed downstream migration gate
  in TANGLE-07 and preserve the existing hook interface.
- With the governing plan indexed and runtime source unchanged, routed
  `cargo fmt --all -- --check` and
  `cargo test --locked -p tangle --test source_invariant` passed. The test
  executable ran five cases, including required tenancy, stale API names, and
  Pocket-native and tenancy source boundaries. Later checkpoints qualify the
  runtime behavior changed from this baseline.

### TANGLE-01 configuration evidence

- The effective store base is the directory containing the host configuration.
  Validation resolves symlink aliases through existing ancestors and detects
  colliding or nested tenant store roots before any Pocket open.
- `groups.relay_secret` remains the single identity input and is now required
  even for group-disabled tenants. The public key derives during config
  validation and appears in NIP-11, redacted config inspection, and tenant
  manifests. The embedded relay retains its own configuration contract.
- Routed format, locked all-target workspace check and strict Clippy passed.
  The routed `tangle` and `tangle_runtime` suites ran 284 passing cases. Both
  Draft 2020-12 schemas accepted the checked-in examples. Standalone config
  validation and redacted inspection passed against those examples.

### TANGLE-02 lifecycle evidence

- Active tenants open in bounded batches. Settings and readiness are checked
  before serving. Failed open, bind, or serve paths attempt to sync every
  opened store, with errors collected per tenant.
- The standalone process uses the same shutdown path for SIGINT and SIGTERM
  on Unix and Ctrl-C on Windows. WebSocket admission stops during drain. The
  host waits for connection permits to be released before syncing the stores.
- Routed format, locked all-target workspace check, strict Clippy and 286
  `tangle` and `tangle_runtime` tests passed on macOS. The tests witnessed
  concurrent opens at the configured cap, sibling cleanup after startup failure,
  listener bind failure, WebSocket drain, and a clean binary exit on SIGTERM.

### TANGLE-03 routing and AUTH evidence

- The host requires exactly one canonical Host and rejects conflicting URI
  authorities. Both forwarding headers are ignored and config validation
  refuses to enable forwarded routing in the direct Host deployment.
- NIP-11 varies on `Accept` and carries `Cache-Control: no-store`. A valid
  tenant authority is resolved before content negotiation or WebSocket dispatch.
  AUTH validates the tenant realm and the session-specific challenge.
- Routed format, locked all-target workspace check, strict Clippy and 288
  `tangle` and `tangle_runtime` tests passed. Direct router requests rejected
  duplicate and conflicting authorities. Binary and socket tests verified
  tenant NIP-11, AUTH scope and exact zero stored AUTH events with no live AUTH
  delivery. Both schemas accepted the examples and rejected invalid settings.

### TANGLE-04 capacity control evidence

- Active tenant and tenant-wide subscription caps complement the existing
  host and connection limits. Live subscription requests reserve both scopes
  before historical queries. Failed admission, replacement, CLOSE and session
  teardown release the correct reservations. The upgrade sets frame and message
  bounds from the selected tenant's runtime limits.
- Rate-limit keys expire on admission and have a fixed inventory cap. A full
  inventory preserves existing buckets. Host operational HTTP surfaces require
  a loopback connection. Host totals, tenant-ID-scoped metrics, and the three
  bounded HLL suppression reasons carry no client-supplied metric labels.
- Locked all-target workspace check, strict Clippy and format passed. All 461
  workspace tests passed before the final log redaction, then 292 affected
  tests passed with that change. Full workload measurement remains TANGLE-09.

### TANGLE-05 storage identity evidence

- Serving, backup, export, and offline adoption share an exclusive store lock.
  Cloned runtime handles retain it for the full lifetime of their Pocket access.
  A persisted identity record binds the tenant ID, schema, canonical relay URL,
  and relay public key before serving. An unbound populated store requires an
  explicit offline `tenant adopt` with a hash-matching independent recovery copy.
- Locked all-target workspace check, format, strict Clippy and all 294 affected
  tests passed through the scoped rerun. Tests exercised lock contention and
  lifetime, mismatched identity, offline preimage validation, exact COUNT and
  HLL boundaries, and independent event and signed group state after restart.
  An actual retained-store adoption remains subject to A.2.

### Continuation checkpoint after TANGLE-05

Implementation paused during TANGLE-06. TANGLE-00 through TANGLE-05 are
accepted, ending at `b501214`. Resume from the local commit containing this
checkpoint. The private tracker has TANGLE-05 closed and TANGLE-06 in progress.
The backup, restore and export code is a locally verified candidate. Its full
checkpoint acceptance is still due.

- `backup.rs` stages a v2 tenant bundle with the Pocket files and persisted
  tenant identity. It validates the exact checksum membership and secret-free
  layout before publication. Restore checks the selected tenant identity,
  rechecks copied bytes, verifies event signatures, and opens the recovered
  Pocket and group runtime before publishing the clean target.
- `export.rs` reads Pocket records in bounded pages and stages the JSONL and
  checksum manifest. The manifest is published after the JSONL. `artifact.rs`
  provides same-parent staging and atomic no-replace publication on Linux
  and Apple targets. If a process stops between the two export publications,
  treat the JSONL without its manifest as incomplete. Preserve it for manual
  reconciliation and retry to a fresh destination.
- On macOS ARM64 with Rust 1.99.0, Extbuild doctor, routed
  `cargo fmt --all -- --check`, `cargo check --locked --workspace --all-targets`,
  `cargo clippy --locked --workspace --all-targets -- -D warnings`, and
  `cargo test --locked -p tangle -p tangle_runtime -p tangle_store_pocket --no-fail-fast`
  passed. The three packages ran 309 tests. Those results include the existing
  backup/export and restore tests. Linux publication has not been exercised.

To close TANGLE-06, add a tenant-scoped serving-binary round trip for restored
events, signed group state and exact export IDs. Cover an export that crosses
the page boundary, foreign and malformed manifests, missing and unexpected
members, unsafe or overlapping paths, and staging cleanup after failed
publication. Keep the embeddable portable backup contract and optional JSONL
import disposition. Use only disposable fixtures for this acceptance.

Then continue TANGLE-07 through TANGLE-10 in order. TANGLE-07 requires the
typed downstream cutover before retiring the legacy-shaped parser.
TANGLE-08 owns the independent black-box runner. TANGLE-09 owns empirical
capacity measurement, and TANGLE-10 additionally needs the actual A.4 hardware,
workload and threshold input. This checkpoint records local progress only.

## Handoff step disposition

`Reuse` identifies current code or tests to preserve and requalify.
`Amend` identifies an implementation or evidence gap.
`Defer` records the approved optional scope decision.

| Step | Handoff intent | Checkpoint | Disposition |
| --- | --- | --- | --- |
| 01 | Update repo directives for tangle_v1_mvp tenancy | TANGLE-00 | Reuse |
| 02 | Add source invariant against stale no-multi-tenancy text | TANGLE-00 | Reuse |
| 03 | Introduce tenant identity module | TANGLE-01 | Reuse |
| 04 | Define host and tenant config documents | TANGLE-01 | Amend |
| 05 | Reject old single-relay config | TANGLE-01 | Reuse |
| 06 | Add tenant config directory loader | TANGLE-01 | Amend |
| 07 | Validate tenant uniqueness and paths | TANGLE-01 | Amend |
| 08 | Add inactive tenant validation semantics | TANGLE-01 | Reuse |
| 09 | Add no-secret Debug for tenant configs | TANGLE-01 | Amend |
| 10 | Add config validate CLI | TANGLE-01 | Reuse |
| 11 | Add redacted config inspect CLI | TANGLE-01 | Amend |
| 12 | Create TenantRuntime wrapper | TANGLE-02 | Reuse |
| 13 | Rename runtime config usage to tenant config | TANGLE-02 | Reuse |
| 14 | Add TangleHostRuntime | TANGLE-02 | Reuse |
| 15 | Add TenantRegistry | TANGLE-02 | Reuse |
| 16 | Add bounded tenant startup concurrency | TANGLE-02 | Amend |
| 17 | Refactor server to host runtime | TANGLE-03 | Reuse |
| 18 | Implement Host header tenant routing | TANGLE-03 | Amend |
| 19 | Add trusted proxy config skeleton disabled by default | TANGLE-03 | Amend |
| 20 | Make NIP-11 tenant-aware | TANGLE-03 | Amend |
| 21 | Make AUTH tenant-local | TANGLE-03 | Amend |
| 22 | Ensure tenant-local event bus | TANGLE-04 | Reuse |
| 23 | Ensure tenant-local rate limiter | TANGLE-04 | Amend |
| 24 | Add host connection and subscription caps | TANGLE-04 | Amend |
| 25 | Update metrics model for tenants | TANGLE-04 | Amend |
| 26 | Add host and tenant readiness | TANGLE-04 | Amend |
| 27 | Ensure per-tenant Pocket store isolation | TANGLE-05 | Amend |
| 28 | Test same group id isolation | TANGLE-05 | Reuse |
| 29 | Test generated state uses tenant relay key | TANGLE-05 | Reuse |
| 30 | Test COUNT/HLL tenant isolation | TANGLE-05 | Reuse |
| 31 | Add tenant list CLI | TANGLE-06 | Reuse |
| 32 | Add tenant backup manifest types | TANGLE-06 | Amend |
| 33 | Implement offline tenant backup | TANGLE-06 | Amend |
| 34 | Implement tenant restore | TANGLE-06 | Amend |
| 35 | Implement logical tenant export | TANGLE-06 | Amend |
| 36 | Implement optional logical import if feasible | TANGLE-06 | Defer |
| 37 | Add backup/export integration tests | TANGLE-06 | Amend |
| 38 | Add host router integration tests | TANGLE-07 | Reuse |
| 39 | Add unknown/inactive host tests | TANGLE-07 | Reuse |
| 40 | Remove stale single-runtime public APIs | TANGLE-07 | Amend |
| 41 | Update external integration suite contract references | TANGLE-08 | Amend |
| 42 | Add 20k subscription benchmark profile | TANGLE-09 | Amend |
| 43 | Run and record benchmark smoke | TANGLE-09 | Amend |
| 44 | Add multi-tenant release acceptance gate | TANGLE-10 | Amend |
| 45 | Final audit and cleanup | TANGLE-10 | Amend |
