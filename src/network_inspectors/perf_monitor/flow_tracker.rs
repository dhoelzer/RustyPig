//! network_inspectors/perf_monitor/flow_tracker.{h,cc} — the flow
//! (per-protocol byte/port) perf tracker.
//!
//! Ground faces (md5 flow_tracker.cc `dddcf00a20564534bb153f8d9904cafd`,
//! 359 lines; flow_tracker.h `e0bdd407f6726dcab6dad73635fc0739`, 61 lines):
//!
//!   h :26-:31 `struct FlowProto { std::vector<PegCount> src;
//!       std::vector<PegCount> dst; PegCount high = 0; }`
//!   h :33 `class FlowTracker : public PerfTracker`
//!   cc :38 `#define TRACKER_NAME PERF_NAME "_flow"`
//!   cc :40 `#define MAX_PKT_LEN 9000`
//!   cc :42-:71 ctor — `PerfTracker(perf, TRACKER_NAME, PERF_FLOW)`,
//!       `flow_max_port_to_track(perf->flow_max_port_to_track)`, the six
//!       resizes (`pkt_len_cnt` MAX_PKT_LEN+1; tcp/udp src+dst
//!       flow_max_port_to_track+1; type_icmp UINT8_MAX+1), then the four
//!       `register_section`s (flow / flow_tcp / flow_udp / flow_icmp) +
//!       ten `register_field`s + `finalize_fields()`.
//!   cc :73-:95 `update(Packet*)` — skipped when `is_rebuilt()`
//!       (packet.h :330-:331); TCP -> `update_transport_flows(sp, dp,
//!       tcp, len)`, else UDP -> `update_transport_flows(sp, dp, udp,
//!       len)`, else ICMP -> `type_icmp[icmph->type] += len`; then
//!       `pkt_len_cnt[len]++` (len <= MAX_PKT_LEN) else
//!       `pkt_len_oversize_cnt++`; `byte_total += len`.
//!   cc :97-:101 `process(bool)` — `write(); clear();` (the bool ignored).
//!   cc :103-:119 `clear()` — zeroes byte_total, pkt_len_cnt,
//!       pkt_len_oversize_cnt, tcp/udp src+dst+high, type_icmp.
//!   cc :121-:147 `update_transport_flows(int sport, int dport,
//!       FlowProto& proto, int len)` — the four-branch port rule:
//!       src-tracked-only -> src[sport] += len; dst-tracked-only ->
//!       dst[dport] += len; both-tracked -> both; else high += len.
//!   cc :149-:161 `#ifdef UNIT_TEST` — `MockFlowTracker : public
//!       FlowTracker` (clear() override is a NO-OP so the test can read
//!       post-process state; `real_clear()` calls the real body) and the
//!       four `TEST_CASE`s ("no protocol" cc :163-:205, "icmp"
//!       cc :207-:250, "tcp" cc :252-:304, "udp" cc :306-:358) that read
//!       the registered views BACK after `process(false)` and re-read
//!       them as zero after `real_clear()`.
//!
//! # Deviations (documented in KNOWN DEVIATIONS.md, row 506)
//!
//! (a) The `PerfConfig*` ctor param drops (U80/U81 deviation (a) family)
//!     — but unlike U81's PERF_CPU, the ground ctor READS
//!     `perf->flow_max_port_to_track` (cc :43) and it is
//!     behaviourally relevant (it sizes the src/dst vectors and drives
//!     the four-branch rule). The port therefore takes it as an explicit
//!     ctor param (`flow_max_port_to_track: u32`). Ground default is 0
//!     (perf_module.h :95); the config leg is
//!     `config->flow_max_port_to_track = v.get_uint16()` (perf_module.cc
//!     :318), so u32 spans the full config range. `PERF_FLOW` (cc :42)
//!     has no seat on the landed `PerfTracker` and is cite-only (same
//!     posture as U81's PERF_CPU).
//!
//! (b) THE VECTOR ALIASING DEVIATION — the vector generalization of the
//!     U81 row-505 law. The ground registers `std::vector<PegCount>*`
//!     members (cc :55/:59/:60/:64/:65/:69) and its UNIT_TESTs read the
//!     registered views BACK after `update`/`process` mutated them
//!     (`ipc->at(127)` etc., cc :194-:196, :242-:244, :296-:298,
//!     :350-:352). That read-after-write-through-a-registered-pointer
//!     pattern is UNSOUND in Rust: Miri flags the held shared view as
//!     invalidated by the write under BOTH Stacked Borrows and Tree
//!     Borrows, and the stable compiler can miscompile the read as a
//!     stale value. The port therefore OWNS per-element
//!     `Cell<PegCount>` counters in leaked `Vec`s (the U81 Cell-owner
//!     law, generalized from one Cell per scalar field to one Cell per
//!     vector element): `update` writes via `Cell::set`, read-back rides
//!     the sound `Cell::get()` accessors (`byte_total()`,
//!     `packets_by_bytes(idx)`, ...), and the registered
//!     `&'static [PegCount]` views serve as stable identity / the
//!     formatter's write face only. The leak is bounded: one tracker per
//!     packet thread; at the ground's default test config (max 1024) the
//!     counters total MAX_PKT_LEN+1 + 4*(max+1) + 256 = 10,365 Cells
//!     (~83 KB) plus four scalar Cells.
//!
//! (c) The `clear()` override seam. Ground `MockFlowTracker` overrides
//!     the `protected virtual clear()` (cc :158) with a no-op and
//!     exposes `real_clear()` (cc :160) so the test can read
//!     post-process state and then zero on demand. Rust has no virtual,
//!     so the clear rides an injectable hook (`set_clear`), the house
//!     `set_clocks` precedent (U81). `process` calls the hook;
//!     `real_clear` always runs the real body (cc :103-:119).
//!
//! (d) The `write()` leg rides the landed `PerfTracker::process` seam
//!     (`fmt: &mut dyn PerfFormatterIo`, `out: &mut Option<File>`)
//!     rather than the ground's `PerfFormatter*` member
//!     (perf_tracker.h :77) — the Rust `PerfTracker` holds no formatter
//!     field (U80 deviation (c), U81 deviation (d)). A `FlowFormatterIo`
//!     bridge (this file) adapts a `&mut PerfFormatter` to the seam,
//!     mirroring ground's MockFormatter key-collection
//!     (perf_formatter.h :107-:120).
//!
//! (e) The `process(bool)` bool drops (the ground ignores it, cc :97;
//!     U81 dropped the same shape).
//!
//! (f) Port scalar widths. Ground `update_transport_flows` takes
//!     `int sport, int dport, int len` (cc :121-:122); the seats are
//!     `uint16_t` (DecodeData sp/dp, decode_data.h :170-:171) and
//!     `uint32_t` (pktlen, packet.h :162). The comparisons
//!     `sport <= flow_max_port_to_track` are evaluated in u32 —
//!     equivalent for all uint16 port values and for the
//!     get_uint16-bounded max (perf_module.cc :318).

use crate::framework::counts::PegCount;
use crate::network_inspectors::perf_monitor::perf_formatter::PerfFormatter;
use crate::network_inspectors::perf_monitor::perf_tracker::PerfTracker;
use crate::protocols::packet::Packet;

/// cc :38 `#define TRACKER_NAME PERF_NAME "_flow"`. The C macro expands
/// `PERF_NAME` ("perf_monitor", perf_module.rs :63) to a literal, so the
/// port spells the expansion directly (`concat!` cannot take a const;
/// the U81 TRACKER_NAME precedent, cpu_tracker.rs :54).
pub const TRACKER_NAME: &str = "perf_monitor_flow";

/// cc :40 `#define MAX_PKT_LEN 9000` — packets at or below this land in
/// `pkt_len_cnt[len]`; above it rides `pkt_len_oversize_cnt`.
pub const MAX_PKT_LEN: u32 = 9000;

/// Derive the formatter's `&'static PegCount` registration view from a
/// leaked `Cell<PegCount>` (deviation (b); the U81 `cell_static_ref`
/// precedent, cpu_tracker.rs :92-:95).
///
/// SAFETY: the Cell is leaked for the whole program (`Box::leak` in the
/// ctor), so the derived `&'static PegCount` outlives any borrow and
/// points at the same location `update` writes via `Cell::set`. `Cell`
/// is `#[repr(transparent)]` over its value, so `*const Cell<PegCount>`
/// cast to `*const PegCount` addresses the value itself.
fn cell_static_ref(c: &'static std::cell::Cell<PegCount>) -> &'static PegCount {
    let p = c as *const std::cell::Cell<PegCount> as *const PegCount;
    unsafe { &*p }
}

/// Derive the formatter's `&'static [PegCount]` registration view from a
/// leaked `Vec<Cell<PegCount>>` (deviation (b); the vector
/// generalization of `cell_static_ref`).
///
/// SAFETY: the Vec is leaked in the ctor and NEVER resized afterwards
/// (the resizes, cc :45-:50, happen before the registrations, cc :52-:68),
/// so the heap buffer address is stable for the program's life. `Cell`
/// is `#[repr(transparent)]` over its value, so the element pointer cast
/// addresses the counter values themselves. The twin reads back through
/// the sound `Cell::get()` accessors, never through this view after a
/// write (the row-505 law).
fn vec_static_slice(v: &'static Vec<std::cell::Cell<PegCount>>) -> &'static [PegCount] {
    let p = v.as_ptr() as *const std::cell::Cell<PegCount> as *const PegCount;
    unsafe { std::slice::from_raw_parts(p, v.len()) }
}

/// h :26-:31 `struct FlowProto { std::vector<PegCount> src;
/// std::vector<PegCount> dst; PegCount high = 0; }`.
///
/// The vectors/counter ride per-element `Cell` owners in leaked Vecs
/// (deviation (b)); `FlowProto` itself is Copy (three shared handles).
#[derive(Debug, Clone, Copy)]
pub struct FlowProto {
    /// h :28 `std::vector<PegCount> src` (Cell-per-element owner).
    pub src: &'static Vec<std::cell::Cell<PegCount>>,
    /// h :29 `std::vector<PegCount> dst` (Cell-per-element owner).
    pub dst: &'static Vec<std::cell::Cell<PegCount>>,
    /// h :30 `PegCount high = 0` (Cell owner).
    pub high: &'static std::cell::Cell<PegCount>,
}

/// `class FlowTracker : public PerfTracker` (flow_tracker.h :33).
///
/// Composition, not inheritance (house no-inheritance law —
/// `csv_formatter.rs:38 pub base: PerfFormatter`): the C base
/// `PerfTracker(perf, TRACKER_NAME, PERF_FLOW)` re-expresses as
/// `PerfTracker::new(TRACKER_NAME)` (deviation (a)).
pub struct FlowTracker {
    /// The C base `PerfTracker` (flow_tracker.h :33).
    pub base: PerfTracker,

    /// h :45 `PegCount byte_total = 0` (Cell owner: update writes,
    /// `byte_total()` reads back).
    byte_total: &'static std::cell::Cell<PegCount>,

    /// h :46 `int flow_max_port_to_track` (deviation (a)/(f): u32, the
    /// get_uint16-bounded config scalar).
    flow_max_port_to_track: u32,

    /// h :48 `std::vector<PegCount> pkt_len_cnt` — MAX_PKT_LEN+1
    /// (cc :45) Cell-per-element counters (deviation (b)).
    pkt_len_cnt: &'static Vec<std::cell::Cell<PegCount>>,

    /// h :49 `PegCount pkt_len_oversize_cnt = 0` (Cell owner).
    pkt_len_oversize_cnt: &'static std::cell::Cell<PegCount>,

    /// h :51 `FlowProto udp`
    udp: FlowProto,
    /// h :52 `FlowProto tcp`
    tcp: FlowProto,

    /// h :54 `std::vector<PegCount> type_icmp` — UINT8_MAX+1 = 256
    /// (cc :50) Cell-per-element counters (deviation (b)).
    type_icmp: &'static Vec<std::cell::Cell<PegCount>>,

    /// The injectable clear hook (deviation (c)) — the port's seat for
    /// ground `MockFlowTracker::clear() override {}` (cc :158). The
    /// default runs the real `clear` body (cc :103-:119); the twin
    /// swaps in a no-op to observe post-process state.
    clear_hook: Box<dyn Fn(&FlowTracker)>,
}

/// The default clear hook (deviation (c)): runs the real `clear` body
/// (cc :103-:119). A free function so the ctor can default the hook
/// without borrowing the tracker.
fn real_clear_hook(t: &FlowTracker) {
    t.clear();
}

impl FlowTracker {
    /// cc :42-:71 ctor — `PerfTracker(perf, TRACKER_NAME, PERF_FLOW)`,
    /// the six resizes, then the four `register_section`s + ten
    /// `register_field`s + `finalize_fields`. The formatter is passed in
    /// (the Rust `PerfTracker` holds no formatter field — deviation (d));
    /// `register_section`/`register_field_peg`/`register_field_idx_peg`/
    /// `finalize_fields` ride the public inherent faces (the
    /// `tests/json_formatter_parity_test.rs:195-204` precedent).
    ///
    /// `flow_max_port_to_track` is the explicit seat for the ground's
    /// `perf->flow_max_port_to_track` read (cc :43, deviation (a));
    /// `PERF_FLOW` (cc :42) is cite-only.
    pub fn new(formatter: &mut PerfFormatter, flow_max_port_to_track: u32) -> Self {
        // cc :42 PerfTracker(perf, TRACKER_NAME, PERF_FLOW) — deviation (a)
        let base = PerfTracker::new(TRACKER_NAME);

        // cc :45-:50 the resizes — leaked BEFORE the registrations so the
        // registered views (deviation (b)) point at stable buffers.
        let pkt_len_cnt: &'static Vec<std::cell::Cell<PegCount>> =
            Box::leak(Box::new(vec![std::cell::Cell::new(0 as PegCount); (MAX_PKT_LEN + 1) as usize])); // cc :45
        let mk = |n: usize| -> &'static Vec<std::cell::Cell<PegCount>> {
            Box::leak(Box::new(vec![std::cell::Cell::new(0 as PegCount); n]))
        };
        let port_n = (flow_max_port_to_track as usize) + 1;
        let tcp_src = mk(port_n); // cc :46
        let tcp_dst = mk(port_n); // cc :47
        let udp_src = mk(port_n); // cc :48
        let udp_dst = mk(port_n); // cc :49
        let type_icmp: &'static Vec<std::cell::Cell<PegCount>> =
            mk((u8::MAX as usize) + 1); // cc :50 UINT8_MAX + 1

        let byte_total: &'static std::cell::Cell<PegCount> =
            Box::leak(Box::new(std::cell::Cell::new(0 as PegCount))); // h :45
        let pkt_len_oversize_cnt: &'static std::cell::Cell<PegCount> =
            Box::leak(Box::new(std::cell::Cell::new(0 as PegCount))); // h :49
        let tcp_high: &'static std::cell::Cell<PegCount> =
            Box::leak(Box::new(std::cell::Cell::new(0 as PegCount))); // h :30
        let udp_high: &'static std::cell::Cell<PegCount> =
            Box::leak(Box::new(std::cell::Cell::new(0 as PegCount))); // h :30

        let tcp = FlowProto { src: tcp_src, dst: tcp_dst, high: tcp_high };
        let udp = FlowProto { src: udp_src, dst: udp_dst, high: udp_high };

        let t = FlowTracker {
            base,
            byte_total,
            flow_max_port_to_track,
            pkt_len_cnt,
            pkt_len_oversize_cnt,
            udp,
            tcp,
            type_icmp,
            clear_hook: Box::new(real_clear_hook),
        };

        // cc :52-:70 the registration face.
        formatter.register_section("flow");
        formatter.register_field_peg("byte_total", cell_static_ref(t.byte_total));
        formatter.register_field_idx_peg("packets_by_bytes", vec_static_slice(t.pkt_len_cnt));
        formatter.register_field_peg("oversized_packets", cell_static_ref(t.pkt_len_oversize_cnt));

        formatter.register_section("flow_tcp");
        formatter.register_field_idx_peg("bytes_by_source", vec_static_slice(t.tcp.src));
        formatter.register_field_idx_peg("bytes_by_dest", vec_static_slice(t.tcp.dst));
        formatter.register_field_peg("high_port_bytes", cell_static_ref(t.tcp.high));

        formatter.register_section("flow_udp");
        formatter.register_field_idx_peg("bytes_by_source", vec_static_slice(t.udp.src));
        formatter.register_field_idx_peg("bytes_by_dest", vec_static_slice(t.udp.dst));
        formatter.register_field_peg("high_port_bytes", cell_static_ref(t.udp.high));

        formatter.register_section("flow_icmp");
        formatter.register_field_idx_peg("bytes_by_type", vec_static_slice(t.type_icmp));

        formatter.finalize_fields();

        t
    }

    /// cc :73-:95 `update(Packet*)` — skipped entirely when
    /// `is_rebuilt()` (packet.h :330-:331; the port seat is
    /// `Packet::is_rebuilt()`, packet.rs :743-:745).
    ///
    /// TCP first, then UDP, then ICMP (the ground's if/else-if chain,
    /// cc :79-:86); then the packet-length bucket (`pkt_len_cnt[len]++`
    /// for len <= MAX_PKT_LEN, else `pkt_len_oversize_cnt++`, cc :88-:91)
    /// and `byte_total += len` (cc :93).
    pub fn update(&self, p: &Packet) {
        if p.is_rebuilt() {
            return;
        }

        let len = p.len; // cc :77 `auto len = p->pktlen` (packet.h :162)

        if !p.ptrs.tcph.is_null() {
            self.update_transport_flows(p.ptrs.sp, p.ptrs.dp, self.tcp, len);
        } else if !p.ptrs.udph.is_null() {
            self.update_transport_flows(p.ptrs.sp, p.ptrs.dp, self.udp, len);
        } else if !p.ptrs.icmph.is_null() {
            // cc :86 type_icmp[p->ptrs.icmph->type] += len
            let ty = unsafe { (*p.ptrs.icmph).type_ } as usize;
            self.type_icmp[ty].set(self.type_icmp[ty].get().wrapping_add(len as PegCount));
        }

        if len <= MAX_PKT_LEN {
            let idx = len as usize;
            self.pkt_len_cnt[idx].set(self.pkt_len_cnt[idx].get().wrapping_add(1));
        } else {
            self.pkt_len_oversize_cnt
                .set(self.pkt_len_oversize_cnt.get().wrapping_add(1));
        }

        self.byte_total.set(self.byte_total.get().wrapping_add(len as PegCount));
    }

    /// cc :97-:101 `process(bool)` — `write(); clear();` (the bool is
    /// ignored, cc :97; deviation (e) drops it; the clear rides the
    /// injectable hook, deviation (c)).
    ///
    /// The C `write()` leg (perf_tracker.cc :150-:182) rides the
    /// `PerfTracker::process` seam in the port (deviation (d)): the
    /// formatter + file arrive as params.
    pub fn process(
        &mut self,
        _e: &mut crate::log::messages::LogEngine,
        fmt: &mut dyn crate::network_inspectors::perf_monitor::perf_tracker::PerfFormatterIo,
        out: &mut Option<std::fs::File>,
    ) {
        let now: i64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        fmt.write(out.as_mut(), now);
        (self.clear_hook)(&*self);
    }

    /// cc :103-:119 `clear()` — zeroes every counter. The ground's is
    /// `protected virtual`; `MockFlowTracker` overrides it to a no-op
    /// (cc :158). The port keeps the real body here and rides the
    /// injectable hook for the override seat (deviation (c)).
    pub fn clear(&self) {
        self.byte_total.set(0); // cc :105

        for c in self.pkt_len_cnt.iter() {
            c.set(0); // cc :107 memset(&pkt_len_cnt[0], ...)
        }
        self.pkt_len_oversize_cnt.set(0); // cc :108

        for c in self.tcp.src.iter() {
            c.set(0); // cc :110
        }
        for c in self.tcp.dst.iter() {
            c.set(0); // cc :111
        }
        self.tcp.high.set(0); // cc :112

        for c in self.udp.src.iter() {
            c.set(0); // cc :114
        }
        for c in self.udp.dst.iter() {
            c.set(0); // cc :115
        }
        self.udp.high.set(0); // cc :116

        for c in self.type_icmp.iter() {
            c.set(0); // cc :118
        }
    }

    /// cc :149-:161 `MockFlowTracker::real_clear()` — always runs the
    /// REAL `clear` body regardless of the hook (the ground calls
    /// `FlowTracker::clear()` explicitly, cc :160).
    pub fn real_clear(&self) {
        self.clear();
    }

    /// Swap the clear hook (deviation (c)) — the port's seat for
    /// ground `MockFlowTracker::clear() override {}` (cc :158). The
    /// closure must outlive the call (it is copied into the tracker), so
    /// pass an owned `Fn` (the `set_clocks` precedent, U81).
    pub fn set_clear<F>(&mut self, f: F)
    where
        F: Fn(&FlowTracker) + 'static,
    {
        self.clear_hook = Box::new(f);
    }

    /// cc :121-:147 `update_transport_flows(int sport, int dport,
    /// FlowProto& proto, int len)` — the four-branch port rule
    /// (deviation (f) evaluates the comparisons in u32):
    ///
    ///   - sport tracked, dport NOT -> `src[sport] += len`
    ///   - dport tracked, sport NOT -> `dst[dport] += len`
    ///   - both tracked             -> `src[sport] += len` AND
    ///                                 `dst[dport] += len`
    ///   - neither                  -> `high += len`
    fn update_transport_flows(&self, sport: u16, dport: u16, proto: FlowProto, len: u32) {
        let max = self.flow_max_port_to_track;
        let s = sport as u32;
        let d = dport as u32;
        let len64 = len as PegCount;

        if s <= max && d > max {
            proto.src[s as usize].set(proto.src[s as usize].get().wrapping_add(len64));
        } else if d <= max && s > max {
            proto.dst[d as usize].set(proto.dst[d as usize].get().wrapping_add(len64));
        } else if s <= max && d <= max {
            proto.src[s as usize].set(proto.src[s as usize].get().wrapping_add(len64));
            proto.dst[d as usize].set(proto.dst[d as usize].get().wrapping_add(len64));
        } else {
            proto.high.set(proto.high.get().wrapping_add(len64));
        }
    }

    // --- the sound read-back accessors (deviation (b) law) -----------
    // The ground's UNIT_TESTs read the registered views back after
    // mutation (cc :194-:196 etc.); the port reads back through these
    // `Cell::get()` faces instead (the row-505 law, generalized).

    /// h :45 `byte_total` read face (ground key `flow.byte_total`).
    pub fn byte_total(&self) -> PegCount { self.byte_total.get() }

    /// h :48 `pkt_len_cnt[idx]` read face (ground key
    /// `flow.packets_by_bytes`, `ipc->at(idx)`, cc :194-:196).
    pub fn packets_by_bytes(&self, idx: usize) -> PegCount { self.pkt_len_cnt[idx].get() }

    /// h :49 `pkt_len_oversize_cnt` read face (ground key
    /// `flow.oversized_packets`, cc :197).
    pub fn oversized_packets(&self) -> PegCount { self.pkt_len_oversize_cnt.get() }

    /// h :52 `tcp.src[idx]` read face (ground key `flow_tcp.bytes_by_source`).
    pub fn tcp_bytes_by_source(&self, idx: usize) -> PegCount { self.tcp.src[idx].get() }

    /// h :52 `tcp.dst[idx]` read face (ground key `flow_tcp.bytes_by_dest`).
    pub fn tcp_bytes_by_dest(&self, idx: usize) -> PegCount { self.tcp.dst[idx].get() }

    /// h :52 `tcp.high` read face (ground key `flow_tcp.high_port_bytes`).
    pub fn tcp_high_port_bytes(&self) -> PegCount { self.tcp.high.get() }

    /// h :51 `udp.src[idx]` read face (ground key `flow_udp.bytes_by_source`).
    pub fn udp_bytes_by_source(&self, idx: usize) -> PegCount { self.udp.src[idx].get() }

    /// h :51 `udp.dst[idx]` read face (ground key `flow_udp.bytes_by_dest`).
    pub fn udp_bytes_by_dest(&self, idx: usize) -> PegCount { self.udp.dst[idx].get() }

    /// h :51 `udp.high` read face (ground key `flow_udp.high_port_bytes`).
    pub fn udp_high_port_bytes(&self) -> PegCount { self.udp.high.get() }

    /// h :54 `type_icmp[idx]` read face (ground key
    /// `flow_icmp.bytes_by_type`, cc :242-:244).
    pub fn icmp_bytes_by_type(&self, idx: usize) -> PegCount { self.type_icmp[idx].get() }

    /// h :46 `flow_max_port_to_track` read face.
    pub fn flow_max_port_to_track(&self) -> u32 { self.flow_max_port_to_track }
}

/// The `PerfFormatterIo` bridge (deviation (d)) — adapts a
/// `&mut PerfFormatter` to the landed seam, mirroring ground's
/// MockFormatter key-collection (perf_formatter.h :107-:120) and the
/// U81 `CpuFormatterIo` precedent (cpu_tracker.rs :358-:406).
///
/// The ground MockFormatter::write walks `values` / `field_names` and
/// emplaces `section.field` -> `FormatterValue` into `public_values`;
/// the landed `PerfFormatter` has no `public_values` seat, so this
/// bridge records the keys for the twin's read-back.
pub struct FlowFormatterIo<'a> {
    fmt: &'a mut PerfFormatter,
    /// The `section.field` keys the ground's MockFormatter would collect.
    pub keys: Vec<String>,
}

impl<'a> FlowFormatterIo<'a> {
    pub fn new(fmt: &'a mut PerfFormatter) -> Self {
        FlowFormatterIo { fmt, keys: Vec::new() }
    }

    /// Record the `section.field` keys (the MockFormatter `public_values`
    /// seat — perf_formatter.h :109 `std::map<std::string, FormatterValue>`).
    pub fn collect_keys(&mut self) {
        self.keys.clear();
        for (i, sec) in self.fmt.section_names.iter().enumerate() {
            if let Some(fields) = self.fmt.field_names.get(i) {
                for fname in fields {
                    self.keys.push(format!("{}.{}", sec, fname));
                }
            }
        }
    }
}

impl<'a> crate::network_inspectors::perf_monitor::perf_tracker::PerfFormatterIo for FlowFormatterIo<'a> {
    fn init_output(&mut self, out: Option<&mut std::fs::File>) {
        // The ground MockFormatter does not override init_output; the
        // base PerfFormatter::init_output is the ground's mutable FILE*
        // seat (h :87; U85-prep gap-2), so the handle passes straight
        // through (no reborrow).
        self.fmt.init_output(out);
        self.collect_keys();
    }

    fn write(&mut self, _out: Option<&mut std::fs::File>, _timestamp: i64) {
        // Ground MockFormatter::write (perf_formatter.h :111-:119)
        // ignores the FILE* and only collects `public_values`
        // (`section.field` -> FormatterValue). The port has no
        // public_values seat, so the bridge collects the keys — the
        // twin's read-back face — and writes no bytes, exactly like
        // the ground's MOCK format path (config.format = PerfFormat::MOCK,
        // flow_tracker.cc :169).
        self.collect_keys();
    }

    fn allow_append(&self) -> bool { self.fmt.allow_append() }
    fn get_extension(&self) -> &str { self.fmt.get_extension() }
    fn get_tracker_name(&self) -> &str { self.fmt.get_tracker_name() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_inspectors::perf_monitor::perf_tracker::PerfFormatterIo;
    use crate::protocols::icmp4::ICMPHdr;
    use crate::protocols::packet::PKT_REBUILT_STREAM;
    use crate::protocols::tcp::TCPHdr;
    use crate::protocols::udp::UDPHdr;

    /// A no-op PerfFormatterIo so process()'s write() leg is inert for
    /// the math-under-test paths (the U81 NullIo precedent).
    struct NullIo;
    impl PerfFormatterIo for NullIo {
        fn init_output(&mut self, _out: Option<&mut std::fs::File>) {}
        fn write(&mut self, _out: Option<&mut std::fs::File>, _timestamp: i64) {}
        fn allow_append(&self) -> bool { true }
        fn get_extension(&self) -> &str { "" }
        fn get_tracker_name(&self) -> &str { "" }
    }

    fn run_process(t: &mut FlowTracker) {
        let mut log = crate::log::messages::LogEngine::default();
        let mut nofile: Option<std::fs::File> = None;
        let mut null = NullIo;
        t.process(&mut log, &mut null, &mut nofile);
    }

    /// cc :163-:205 TEST_CASE("no protocol") — the ground vectors:
    /// len 127 x1, len 256 x2, len 32000 x1 -> byte_total 32639,
    /// packets_by_bytes[127] 1, [256] 2, oversized 1; real_clear -> 0.
    #[test]
    fn no_protocol_ground_vectors() {
        let mut fmt = PerfFormatter::new("test");
        let mut t = FlowTracker::new(&mut fmt, 1024); // cc :170
        t.set_clear(|_| {}); // cc :158 MockFlowTracker no-op clear

        let mut p = Packet::new(Vec::new(), 0);
        p.packet_flags = 0; // cc :177
        p.ptrs.tcph = std::ptr::null(); // cc :178
        p.ptrs.udph = std::ptr::null(); // cc :179
        p.ptrs.icmph = std::ptr::null(); // cc :180

        p.len = 127; // cc :182
        t.update(&p);
        p.len = 256; // cc :185-:187
        t.update(&p);
        t.update(&p);
        p.len = 32000; // cc :189
        t.update(&p);

        run_process(&mut t);

        assert_eq!(t.byte_total(), 32639); // cc :193
        assert_eq!(t.packets_by_bytes(123), 0); // cc :194
        assert_eq!(t.packets_by_bytes(127), 1); // cc :195
        assert_eq!(t.packets_by_bytes(256), 2); // cc :196
        assert_eq!(t.oversized_packets(), 1); // cc :197

        t.real_clear(); // cc :199
        assert_eq!(t.byte_total(), 0); // cc :200
        assert_eq!(t.packets_by_bytes(123), 0); // cc :201
        assert_eq!(t.packets_by_bytes(127), 0); // cc :202
        assert_eq!(t.packets_by_bytes(256), 0); // cc :203
        assert_eq!(t.oversized_packets(), 0); // cc :204
    }

    /// cc :207-:250 TEST_CASE("icmp") — type 3 len 127, type 9 len 256
    /// x2, type 127 len 32000 -> bytes_by_type[3] 127, [9] 512,
    /// [127] 32000; real_clear -> 0.
    #[test]
    fn icmp_ground_vectors() {
        let mut fmt = PerfFormatter::new("test");
        let mut t = FlowTracker::new(&mut fmt, 1024);
        t.set_clear(|_| {});

        let mut p = Packet::new(Vec::new(), 0);
        p.packet_flags = 0;
        p.ptrs.tcph = std::ptr::null();
        p.ptrs.udph = std::ptr::null();

        let icmp3 = ICMPHdr { type_: 3, code: 0, csum: 0, data: [0; 4] };
        p.ptrs.icmph = &icmp3 as *const ICMPHdr;
        p.len = 127;
        t.update(&p);

        let icmp9 = ICMPHdr { type_: 9, code: 0, csum: 0, data: [0; 4] };
        p.ptrs.icmph = &icmp9 as *const ICMPHdr;
        p.len = 256;
        t.update(&p);
        t.update(&p);

        let icmp127 = ICMPHdr { type_: 127, code: 0, csum: 0, data: [0; 4] };
        p.ptrs.icmph = &icmp127 as *const ICMPHdr;
        p.len = 32000;
        t.update(&p);

        run_process(&mut t);

        assert_eq!(t.icmp_bytes_by_type(3), 127); // cc :242
        assert_eq!(t.icmp_bytes_by_type(9), 512); // cc :243
        assert_eq!(t.icmp_bytes_by_type(127), 32000); // cc :244

        t.real_clear(); // cc :246
        assert_eq!(t.icmp_bytes_by_type(3), 0); // cc :247
        assert_eq!(t.icmp_bytes_by_type(9), 0); // cc :248
        assert_eq!(t.icmp_bytes_by_type(127), 0); // cc :249
    }

    /// cc :252-:304 TEST_CASE("tcp") — (127, sp 1024/dp 1025),
    /// (256, sp 1025/dp 1024) x2, (512, sp 1024/dp 1024) x3,
    /// (32000, sp 1025/dp 1025) -> src[1024] 1663, dst[1024] 2048,
    /// high 32000; real_clear -> 0.
    #[test]
    fn tcp_ground_vectors() {
        let mut fmt = PerfFormatter::new("test");
        let mut t = FlowTracker::new(&mut fmt, 1024);
        t.set_clear(|_| {});

        let mut p = Packet::new(Vec::new(), 0);
        p.packet_flags = 0;
        let tcp = TCPHdr {
            th_sport: 0, th_dport: 0, th_seq: 0, th_ack: 0, th_offx2: 0,
            th_flags: 0, th_win: 0, th_sum: 0, th_urp: 0,
        };
        p.ptrs.tcph = &tcp as *const TCPHdr; // cc :266
        p.ptrs.udph = std::ptr::null();
        p.ptrs.icmph = std::ptr::null();

        p.len = 127; p.ptrs.sp = 1024; p.ptrs.dp = 1025; // cc :272-:275
        t.update(&p);
        p.len = 256; p.ptrs.dp = 1024; p.ptrs.sp = 1025; // cc :277-:281
        t.update(&p);
        t.update(&p);
        p.len = 512; p.ptrs.dp = 1024; p.ptrs.sp = 1024; // cc :283-:288
        t.update(&p);
        t.update(&p);
        t.update(&p);
        p.len = 32000; p.ptrs.dp = 1025; p.ptrs.sp = 1025; // cc :290-:293
        t.update(&p);

        run_process(&mut t);

        assert_eq!(t.tcp_bytes_by_source(1024), 1663); // cc :296
        assert_eq!(t.tcp_bytes_by_dest(1024), 2048); // cc :297
        assert_eq!(t.tcp_high_port_bytes(), 32000); // cc :298

        t.real_clear(); // cc :300
        assert_eq!(t.tcp_bytes_by_source(1024), 0); // cc :301
        assert_eq!(t.tcp_bytes_by_dest(1024), 0); // cc :302
        assert_eq!(t.tcp_high_port_bytes(), 0); // cc :303
    }

    /// cc :306-:358 TEST_CASE("udp") — same vectors as tcp with the udp
    /// FlowProto -> src[1024] 1663, dst[1024] 2048, high 32000;
    /// real_clear -> 0.
    #[test]
    fn udp_ground_vectors() {
        let mut fmt = PerfFormatter::new("test");
        let mut t = FlowTracker::new(&mut fmt, 1024);
        t.set_clear(|_| {});

        let mut p = Packet::new(Vec::new(), 0);
        p.packet_flags = 0;
        let udp = UDPHdr { uh_sport: 0, uh_dport: 0, uh_len: 0, uh_chk: 0 };
        p.ptrs.tcph = std::ptr::null();
        p.ptrs.udph = &udp as *const UDPHdr; // cc :321
        p.ptrs.icmph = std::ptr::null();

        p.len = 127; p.ptrs.sp = 1024; p.ptrs.dp = 1025; // cc :326-:329
        t.update(&p);
        p.len = 256; p.ptrs.dp = 1024; p.ptrs.sp = 1025; // cc :331-:335
        t.update(&p);
        t.update(&p);
        p.len = 512; p.ptrs.dp = 1024; p.ptrs.sp = 1024; // cc :337-:342
        t.update(&p);
        t.update(&p);
        t.update(&p);
        p.len = 32000; p.ptrs.dp = 1025; p.ptrs.sp = 1025; // cc :344-:347
        t.update(&p);

        run_process(&mut t);

        assert_eq!(t.udp_bytes_by_source(1024), 1663); // cc :350
        assert_eq!(t.udp_bytes_by_dest(1024), 2048); // cc :351
        assert_eq!(t.udp_high_port_bytes(), 32000); // cc :352

        t.real_clear(); // cc :354
        assert_eq!(t.udp_bytes_by_source(1024), 0); // cc :355
        assert_eq!(t.udp_bytes_by_dest(1024), 0); // cc :356
        assert_eq!(t.udp_high_port_bytes(), 0); // cc :357
    }

    /// The rebuilt-packet skip (cc :75): a packet flagged
    /// PKT_REBUILT_STREAM contributes nothing.
    #[test]
    fn rebuilt_packets_are_skipped() {
        let mut fmt = PerfFormatter::new("test");
        let t = FlowTracker::new(&mut fmt, 1024);

        let mut p = Packet::new(Vec::new(), 0);
        p.packet_flags = PKT_REBUILT_STREAM;
        p.len = 127;
        t.update(&p);

        assert_eq!(t.byte_total(), 0);
        assert_eq!(t.packets_by_bytes(127), 0);
    }

    /// cc :52-:70 the registration face: four sections, ten fields.
    #[test]
    fn ctor_registers_four_sections_and_ten_fields() {
        let mut fmt = PerfFormatter::new("test");
        let _t = FlowTracker::new(&mut fmt, 1024);

        assert_eq!(fmt.section_names, vec!["flow", "flow_tcp", "flow_udp", "flow_icmp"]);
        assert_eq!(fmt.field_names[0], vec!["byte_total", "packets_by_bytes", "oversized_packets"]);
        assert_eq!(fmt.field_names[1], vec!["bytes_by_source", "bytes_by_dest", "high_port_bytes"]);
        assert_eq!(fmt.field_names[2], vec!["bytes_by_source", "bytes_by_dest", "high_port_bytes"]);
        assert_eq!(fmt.field_names[3], vec!["bytes_by_type"]);

        // cc :45-:50 the vector sizes (max = 1024).
        use crate::network_inspectors::perf_monitor::perf_formatter::FormatterValue;
        assert!(matches!(fmt.values[0][0], FormatterValue::Pc(_)));
        assert!(matches!(fmt.values[0][1], FormatterValue::Ipc(s) if s.len() == MAX_PKT_LEN as usize + 1));
        assert!(matches!(fmt.values[1][0], FormatterValue::Ipc(s) if s.len() == 1025));
        assert!(matches!(fmt.values[3][0], FormatterValue::Ipc(s) if s.len() == 256));
    }

    /// The FlowFormatterIo bridge collects the ten `section.field` keys
    /// (the MockFormatter public_values seat).
    #[test]
    fn bridge_collects_keys() {
        let mut fmt = PerfFormatter::new("test");
        let _t = FlowTracker::new(&mut fmt, 1024);
        let mut bridge = FlowFormatterIo::new(&mut fmt);
        bridge.collect_keys();

        assert_eq!(bridge.keys.len(), 10);
        assert_eq!(bridge.keys[0], "flow.byte_total");
        assert_eq!(bridge.keys[1], "flow.packets_by_bytes");
        assert_eq!(bridge.keys[2], "flow.oversized_packets");
        assert_eq!(bridge.keys[3], "flow_tcp.bytes_by_source");
        assert_eq!(bridge.keys[6], "flow_udp.bytes_by_source");
        assert_eq!(bridge.keys[9], "flow_icmp.bytes_by_type");
    }

    /// TRACKER_NAME == PERF_NAME "_flow" (cc :38).
    #[test]
    fn tracker_name_const() {
        assert_eq!(TRACKER_NAME, "perf_monitor_flow");
        assert_eq!(MAX_PKT_LEN, 9000); // cc :40
    }
}
