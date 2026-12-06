# row 19o — the e-vent-tra-ce pair harness (the event-trace facility home)

THE EIGHTH zero-gate control row of the detection-OPTION campaign.

## the ground identity

| face | L | md5 |
|------|---|-----|
| `detection/event_trace.cc` | 136 | `075ed1ef78b002ece50303cee40f3bf2` |
| `detection/event_trace.h` | 42 | `d2cb8306fd674e4d241a1dea7d022051` |
| ledger | 178 | — |

The pair is the EVENT-TRACE FACILITY TU: `LogBuffer` (cc :43-:76, the
private hex/text dumper), `EventTrace_Log` (cc :78-:106), `EventTrace_Init`
(cc :108-:122) and `EventTrace_Term` (cc :124-:136). The h :36 face
(`inline int EventTrace_IsEnabled(const snort::SnortConfig* sc)`) rides the
cc :40/:41 `static THREAD_LOCAL TextLog* tlog` + `static THREAD_LOCAL
unsigned nEvents` DEFINITION seats.

## the dialect face is ZERO

TEST_CASE / TEST( / CATCH / UNIT_TEST / CPPUTEST / REG_TEST all count
EXACTLY-0 in BOTH ground files (walked), and the pair carries NO daq face
(cc :0 / h :0). The cc's only preprocessor ladder is the cc :21-:23
`#ifdef HAVE_CONFIG_H` / `#include "config.h"` / `#endif` seat — the
config-hood gate, NOT a dialect gate. The shipped object is therefore a
VACUOUS-BY-ABSENCE face in the same sense as the 19j ro / 19m dtn / 19n dtt
controls: the in-TU test determinism guards are ABSENT, so the plain object
and the `-DUNIT_TEST` object are BYTE-IDENTICAL.

## THE-FOUR-NUANCES vs the 19n template

1. **THE BARE REGIME IS ASYMMETRIC** (the 19l shape, NOT the 19m one). The
   h is SELF-CONTAINED (it rides cassert + ips_action.h + snort_config.h),
   so the bare h probe is SILENT rc0; the cc pulls events/event.h + the
   unlanded seam heads, so the bare cc probe DIES at cc :27:10. The 19m bare
   regime was SYMMETRIC (BOTH probes died) — this face is NOT that.
2. **THE SHIPPED OBJECT CARRIES TWO LIVE tls SEATS ON THE `b` FACE.** The
   cc :40/:41 `static THREAD_LOCAL TextLog* tlog` + `static THREAD_LOCAL
   unsigned nEvents` DEFINITIONS ride the SHIPPED arm (NOT behind a dialect
   gate), so the plain object carries the tlog + nEvents seats on the nm
   LOWERCASE `b` data face (b=2). The 19n row's eventqPerfStats seat rode
   the UPPERCASE `B` TLS-bss face (a ProfileStats class object) — this row's
   seats are a sink-POINTER + a scalar (trivially zero-init).
3. **THE DAQ TRIO SWAP IS A CLOSURE REQUIREMENT, RIDDEN UP FRONT.** The
   donor daq.h stub's DAQ_PktHdr_t has NO `ts` member (the 19m/19n closure
   law); the cc's transitive detection_options.h reads `DAQ_PktHdr_t::ts`.
   The real libdaq trio (api/) carries the `ts` member => it is swapped in
   BEFORE the graft loop. Unlike 19n (where the swap was a separate FACE3
   leg over a stub-graft object), here the stub face IS the real face, so
   there is NO stub-vs-real md5 delta. This row needs NO
   detection_engine.h stub-swap (the 19n one was pair-specific).
4. **THE APP-UNDEF CENSUS IS TEN, NOT ZERO.** The cc body calls the
   unlanded `TextLog` / `SnortConfig` / `Packet` / `Event` / `IpsAction`
   faces, so the shipped object posts app-undef=10 (the 19m empty ladder
   posted ZERO). The plain object is still VACUOUS-BY-ABSENCE (plain == ut
   BYTE-IDENTICAL — the dialect gates are ABSENT).

## the closure

The donor hull (`tools/ipheavy_harness/copy`) is the include base. After the
real libdaq trio is swapped in UP FRONT (the daq-daq law), the graft loop
walks the 200-seat candidate list (events/, search_engines/, ports/,
network_inspectors/reputation/ all ride the 19o resolver) until the cc
compiles rc0. Measured: **11 grafts** (detection_buf.h, rule_option_types.h,
signature.h, event.h, mpse.h, mpse_batch.h, ips_context.h, port_group.h,
rules.h, search_common.h, treenodes.h), plain md5
`b648197e4cdb781b248104baf80684d8`, plain == ut BYTE-IDENTICAL.

## the nm census (the shipped object)

```
app-undef = 10   (TextLog_Init/Print/Term, SnortConfig::get_conf, Packet
                  faces, Event::get_curr_seq_num, IpsAction::get_string, ...)
_ZL-def   = 7    (the LogBuffer + the cc-local seats)
b-seats   = 2    (the tlog + nEvents tls seats ride the nm LOWERCASE `b`
                  data face — a sink-pointer + a scalar, NOT the 19n
                  eventqPerfStats UPPERCASE `B` TLS-bss class-object face)
d-seats   = 1
tls(tlog/nEvents) = 2
```

## the E9 dup-link receipt

plain + ut objects linked together collide: rc=1, multidef=3, undefref=33
(the duplicate non-static EventTrace_* definitions).

## the landing gates

- `src/detection/mod.rs` = 23 lines (the `pub mod etr;` wir-ing li-ne rode
  the cascade 22 -> 23; the 62d6fac complete-fl-ip law: EX-A-C-T-L-Y-1 new).
- `src/detection/etr.rs` — zero real `#[allow]`, zero bare `unsafe`,
  zero own-token (the joined ground token `event_trace` rides ONLY as
  FILE-CITES — `event_trace.cc` / `event_trace.h` / `event_trace.txt` — so
  the walk is WORD-BOUNDED and excludes the `event_trace.` file-cites; the
  `event_trace_max` field is a word-char `_` so it NEVER matches).

## THE LAW

ONE commit ONE push; the vectors*.txt are first-run registered seeds
(NEVER edited after); scratch ONLY under the absolute
`/opt/data/cache/scratch/etr_h19o/` — the repo tree NEVER holds a run
artifact.