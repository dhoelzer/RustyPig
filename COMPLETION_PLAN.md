# COMPLETION_PLAN — RustyPig (Snort3 → Rust)

Status snapshot 2026-12-12, at commit after `7cb7c78` (code) / `13ac81f` (wiki).
Supersedes the removed per-phase reports (`PHASE3..PHASE8_STATUS.md`,
`CHAPTER30_*.md`, `LOGGERS_ASSESSMENT.md`, `ROW_30_EXECUTION_PLAN.md`); their
content was historical and is no longer accurate. The live records are:

- `PORTING_PLAN.md` — row table + layer queue (pinned by `tests/nwmod_parity_test.rs`; do not delete)
- `KNOWN DEVIATIONS.md` — every deliberate departure, source-cited (pinned by tests)
- `NEXT.md` — resume ledger (pinned by tests)
- Wiki `Porting-status` — per-lever progress log

## 1. Current status (measured)

| Metric | Value |
|---|---|
| Commits | 1,103 |
| Rust source files / LOC | 1,352 files / 231,582 LOC |
| Ground C++ (src, non-test) | 1,140 .cc / 443,601 LOC + 992 .h |
| Test binaries | 476 |
| Tests passing | 3,829 / 0 failed / 0 ignored |
| Build | green (`cargo build --release`, ~18 s) |
| Remaining `placeholder:` sites in src | 343 |
| Stream dispatch census | 56/56 wired (100% at `4a201ea` census) |

Placeholder distribution by module (grep `placeholder:` in src):

| Module | Count | Tractability |
|---|---|---|
| stream | 103 | mostly blocked (session/tracker deps below) |
| flow | 83 | `ha.rs` 40 (virtual/raw-pointer HA faces), `dump_flows` 18 (CLI), `flow_control` 7 (`ExpectCache`/`delete_active_flows`), `expect_cache` 7 |
| framework | 72 | `inspector.rs` 33 (no refcount model), `pig_pen.rs` 21, `mp_data_bus.rs` 17 |
| service_inspectors | 29 | per-inspector; http family largest |
| others | 59 | filters 9, network_inspectors 9, pub_sub 8, trace/managers/main/dump_config ~23, rest ~10 |

## 2. What is DONE (recent window, N+64..N+66)

- FlowHAState real state struct (`1c64a1b`)
- FlowControl stats-getter delegate cluster + FlowCache size faces (`a41befe`)
- FlowControl get_flow_cache + released-mem delegates (`7cb7c78`)
- Earlier: flow-cache lookup chain (`5c4d6ec`), prune_multiple (`ccbb46d`),
  set_flow_cache_config (`40d0bc7`), set_snort_protocol_id_from_ha (`45e5817`),
  FlowKey init/hash/compare cluster (`7fff924`, `2bc0030`, `cc066a3`),
  FlowStash/FlowDataStore rewrites, Packet ptrs/context/pkth faces,
  IpApi rewrite, all stream dispatch stubs wired (56/56).

## 3. Open blockers (dependency-first)

Landing these requires the named prerequisite first; none may be faked.

1. **ExpectCache** (`flow_control.rs` init_proto/init_exp/add_expected*/get_exp_cache;
   `expect_cache.rs` 7 sites) — needs proto-session function-pointer registry.
2. **delete_active_flows / ActiveSuspendContext / PacketTracerSuspend** — gates
   `FlowCache::delete_flows` (stub returns 0) and `FlowControl::delete_flows`.
3. **TcpSession::clear_session / TcpHAManager::process_deletion / ActiveWorld seat** —
   gates full `check_flow_closed` port.
4. **DetectionEngine::onload + Analyzer switcher + session clear/cleanup** — gates
   `Flow::reset`.
5. **Inspector refcount model** (`inspector.rs` 33 placeholders) — prerequisite for
   InspectorManager, Gadget lifecycle.
6. **HAMessage / FlowHAClient** — rejected as raw-pointer cursor / abstract-virtual
   faces; need an explicit ownership design before any port.
7. **get_vlan_layer / Packet::mplsHdr field** — gates `Stream::populate_flow_key`.
8. **TcpStreamTracker::set_held_packet / HeldPacketQueue** — gates
   `stream_set_packet_action_to_hold`.
9. **Reassembler hierarchy (get_paf_position)** — gates `stream_get_paf_position`.
10. **DataBus real events** (`data_bus.rs` placeholders; DataEvent is PhantomData) —
    gates aux-IP publish, stream expire/log events.

## 4. Step-by-step completion plan

### Phase A — dependency walls (unblocks the most)
1. Port `ExpectCache` + proto-session registry → unblocks flow_control init_proto/
   init_exp/add_expected*/get_exp_cache (7 sites).
2. Port `ActiveSuspendContext` + `delete_active_flows` → unblocks
   `FlowCache::delete_flows` + `FlowControl::delete_flows`.
3. Port `TcpSession::clear_session` + `TcpHAManager::process_deletion` +
   `ActiveWorld` seat → unblocks `check_flow_closed`.
4. Port `DetectionEngine::onload` + analyzer switcher context → unblocks `Flow::reset`.

### Phase B — stream tail
5. `TcpStreamTracker::set_held_packet` + `HeldPacketQueue` real body →
   `stream_set_packet_action_to_hold`.
6. Reassembler hierarchy (at least `get_paf_position`) → `stream_get_paf_position`.
7. `get_vlan_layer` + `Packet::mplsHdr` field → `Stream::populate_flow_key`
   (also un-lands the two deferred `FlowKey::init(DAQ_PktHdr_t)` overloads).
8. Remaining stream state faces (tcp_state_*, udp/user modules, ~103 placeholders)
   as each dependency from Phase A lands.

### Phase C — framework lifecycle
9. `Inspector` refcount model → `InspectorManager` + Gadget lifecycle
   (33 + downstream placeholders).
10. `DataBus` real `DataEvent` → replace publish no-ops; aux-IP/stream events.
11. `pig_pen` / `mp_data_bus` (38 placeholders) as the multi-process layer is scoped.

### Phase D — QA & closeout
12. `FlowHAState::ha_state` allocation site (`flow.rs:1115-1119`) — allocate a real
    `Box::into_raw(FlowHAState)` instead of `null_mut`; audit raw-pointer move safety.
13. `move_to_allowlist` completion: add ground's `trust()` / `last_verdict =
    DAQ_VERDICT_WHITELIST` / `excess_to_allowlist_count++` / `flags.allowed_on_excess`
    legs; then `FlowControl::num_flows`/`allowlist_lru_index` fields to replace the
    two DEVIATION getters with exact ports.
14. Warning burn-down (~96 warnings: unused imports, 2× E0133 on
    `TcpSegmentDescriptor::set_window_scale` until `talker`/`listener` are typed).
15. Three-step task completion: `stringify_tcp_options`, `stream_log`/`flow_log`
    real bodies; `perform_partial_flush`.
16. Phase-4 coverage measurement (never measured); pruned-JSON evidence is
    unrecoverable — re-derive from harness transcripts instead.

### Standing laws (carry into every step)
- Ground tree `/opt/data/snort3-src` is READ-ONLY; md5 identity tests prove it.
- One commit / one push per lever; wiki update after each batch.
- Ground-cite every landed line before hardening into a docblock; locate by symbol,
  never by remembered line number.
- Full suite = `cargo test --release --no-fail-fast`; 0 passed / 0 failed means
  compile failure, not success.
- Never weaken a parity assertion to fix a test; update the test to the new
  real semantics.
- `cargo` at `/opt/data/home/.cargo/bin/cargo`.