# row 19n — the de-tec-t pair harness (the detection dispatch home)

THE SEVENTH zero-gate control row of the detection-OPTION campaign.

## the ground identity

| face | L | md5 |
|------|---|-----|
| `detection/detect.cc` | 155 | `c8355354946bf2943e56897d88ea4f47` |
| `detection/detect.h` | 50 | `112bf4c596ab52a63b9fcfb4dbd49278` |
| ledger | 205 | — |

The pair is the PACKET-LOG-AND-ALERT DISPATCH TU: `snort_ignore` (cc :56),
`snort_log` (cc :58-:64), the TWO `CallLogFuncs` overloads (cc :66-:73 +
cc :75-:111), `CallAlertFuncs` (cc :113-:128) and `check_tags`
(cc :139-:155). The h :35 face (`extern THREAD_LOCAL snort::ProfileStats
eventqPerfStats;`) is the cc :54 `THREAD_LOCAL ProfileStats eventqPerfStats;`
DEFINITION seat.

## the dialect face is ZERO

TEST_CASE / TEST( / CATCH / UNIT_TEST / CPPUTEST / REG_TEST all count
EXACTLY-0 in BOTH ground files (walked), and the pair carries NO daq face
(cc :0 / h :0). The cc's only preprocessor ladder is the cc :27-:29
`#ifdef HAVE_CONFIG_H` / `#include "config.h"` / `#endif` seat — the
config-hood gate, NOT a dialect gate. The shipped object is therefore a
VACUOUS-BY-ABSENCE face in the same sense as the 19j ro / 19m dtn controls:
the in-TU test determinism guards are ABSENT, so the plain object and the
`-DUNIT_TEST` object are BYTE-IDENTICAL.

## THE-FOUR-NUANCES vs the 19m template

1. **THE BARE REGIME IS ASYMMETRIC** (the 19l shape, NOT the 19m one). The
   h is SELF-CONTAINED (it rides only config.h + stddef), so the bare h
   probe is SILENT rc0; the cc pulls events/event.h + the unlanded seam
   heads, so the bare cc probe DIES at cc :33:10. The 19m bare regime was
   SYMMETRIC (BOTH probes died at h :26:10) — this face is NOT that.
2. **THE SHIPPED OBJECT CARRIES ONE LIVE tls SEAT.** The cc :54
   `THREAD_LOCAL ProfileStats eventqPerfStats;` DEFINITION rides the SHIPPED
   arm (NOT behind a dialect gate), so the plain object carries the
   `eventqPerfStats` B-seat (nm `B` face). The 19m shipped object carried
   ZERO tls seat (its seats lived INSIDE `#ifdef DEBUG_MSGS`).
3. **THE TWO STUB-SWAPS ARE CLOSURE REQUIREMENTS.** The donor daq.h stub's
   DAQ_PktHdr_t has NO `ts` member (the 19m closure law), AND the donor
   `detection/detection_engine.h` is an 8-L STUB with ZERO members while
   the cc :68/:80/:100/:141 reads `DetectionEngine::set_check_tags` /
   `get_check_tags` / `get_pub_id`. BOTH the real libdaq trio AND the
   ground `detection_engine.h` are swapped in BEFORE the graft loop.
4. **THE APP-UNDEF CENSUS IS TEN, NOT ZERO.** The cc body calls the
   unlanded `EventManager` / `DataBus` / `Event` / `DetectionEngine` faces,
   so the shipped object posts app-undef=10 (the 19m empty ladder posted
   ZERO). The plain object is still VACUOUS-BY-ABSENCE (plain == ut
   BYTE-IDENTICAL — the dialect gates are ABSENT).

## the closure

The donor hull (`tools/ipheavy_harness/copy`) is the include base. After
the two stub-swaps (the daq trio + the ground `detection_engine.h`) the
graft loop walks the 200-seat candidate list (events/, pub_sub/,
network_inspectors/reputation/, output/, alert/, spooler/, control/, daq/
all ride the 19n resolver) until the cc compiles rc0. Measured: **26
grafts**, plain md5 `6e6b6096e6482335f9b02bae5bb1a89d`, plain == ut
BYTE-IDENTICAL.

## the nm census (the shipped object)

```
app-undef = 10   (EventManager::call_loggers/call_alerters, Event::Event x2,
                  DataBus::publish, DetectionEngine::set_check_tags/
                  get_check_tags/get_pub_id, CheckTagList, snort::pc)
_ZL-def   = 4    (num_protocol_ids, num_protocol_idx, INVALID_PROTOCOL_ID,
                  UNKNOWN_PROTOCOL_ID — the four protocol-id seats)
b-seats   = 0    (the eventqPerfStats tls seat rides the nm `B` TLS-bss face, NOT `b`)
d-seats   = 2
eventqPerfStats = 1  (the nm `B` face — the tls seat)
```

## the E9 dup-link receipt

plain + ut objects linked together collide: rc=1, multidef=7,
undefref=47 (the 7620-byte receipt).

## the landing gates

- `src/detection/mod.rs` = 22 lines (the `pub mod dtt;` wir-ing li-ne rode
  the cascade 21 -> 22; the 62d6fac complete-fl-ip law: EX-A-C-T-L-Y-1 new).
- `src/detection/dtt.rs` — zero real `#[allow]`, zero bare `unsafe`,
  zero own-token (the joined ground token `detect` is a PREFIX of the
  crate's `detection`, so the walk is WORD-BOUNDED and excludes the
  `detect.` file-cites).

## THE LAW

ONE commit ONE push; the vectors*.txt are first-run registered seeds
(NEVER edited after); scratch ONLY under the absolute
`/opt/data/cache/scratch/dtt_h19n/` — the repo tree NEVER holds a run
artifact.