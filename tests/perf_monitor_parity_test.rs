//! tests/perf_monitor_parity_test.rs — PROVISIONAL ROW twin for
//! perf_monitor.{h,cc} (the top-level perf monitor wiring module, row
//! PROVISIONAL — orchestrator assigns). The ground pair is TWO files:
//! /opt/data/snort3-src/src/network_inspectors/perf_monitor/perf_monitor.h
//! (72 L / 2289 B / md5 3d88edb886c91fce1fbdfdc56da51b60) and
//! /opt/data/snort3-src/src/network_inspectors/perf_monitor/perf_monitor.cc
//! (654 L / 17985 B / md5 2dc74bafc79647fac418b81285c39608).
//!
//! The twin pins BOTH ground md5s/line-counts, the landing md5, the
//! cc :611-:653 "Process timing logic" TEST_CASE driven VERBATIM, and
//! the wiring faces (tinit drain order, update_trackers keeper gate,
//! rotate, swap_constraints, enable/disable_profiling, eval counter,
//! show transcript).
//!
//! DEVIATIONS pinned by this file (full text in the production header
//! doc-block, deviations (a)-(q)):
//!   (a) the ground's owned `PerfConfig*` seat rides the real landed
//!       `PerfConfig` (perf_module.rs :162; the `modules`/`resolve`
//!       legs stay LEFT-OPEN behind the PluginManager wall — the
//!       former `PerfConfigSeat` placeholder was REMOVED by U85-item-1);
//!   (i)/(l) the tracker polymorphism rides the caller-supplied
//!       `Tracker` seam closures (the landed sibling family has no
//!       shared trait);
//!   (q) the ground's `PerfTracker*` raw-pointer identities ride
//!       `Rc<RefCell<Tracker>>` + `Rc::ptr_eq`.

use std::cell::{Cell, RefCell};
use std::fs;
use std::path::Path;

use snort3::network_inspectors::perf_monitor::perf_module::{
    PerfConfig, PerfConstraints, PERF_BASE, PERF_CPU, PERF_FLOW, PERF_FLOWIP, PERF_SUMMARY,
};
use snort3::network_inspectors::perf_monitor::perf_monitor::{
    perf_mon_reload_tuner_tinit, perf_mon_reload_tuner_tune_resources, perfmon_stats, pmstats,
    ready_state, ready_to_process, reset_ready_state, seat_flow_ip, seat_trackers,
    set_t_constraints, t_constraints, tracker_names, Tracker, PerfMonitor,
};

use snort3::detection::ips_context::DAQ_PktHdr_t;
use snort3::log::messages::LogEngine;
use snort3::protocols::packet::{Packet, PKT_REBUILT_FRAG, PKT_REBUILT_STREAM};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}
fn read(p: &Path) -> Vec<u8> {
    fs::read(p).expect("read ground")
}

fn md5_hex(bytes: &[u8]) -> String {
    // house std-only MD5 (no md5 crate; the house-md5 law)
    fn md5_rust(input: &[u8]) -> [u8; 16] {
        let mut s = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
        let mut msg = input.to_vec();
        let bit_len = (msg.len() as u64) * 8;
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_le_bytes());
        const K: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
            0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
            0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
            0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
            0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
            0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
            0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
            0xeb86d391,
        ];
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        for chunk in msg.chunks(64) {
            let mut m = [0u32; 16];
            for i in 0..16 {
                m[i] = u32::from_le_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
            }
            let (mut a, mut b, mut c, mut d) = (s[0], s[1], s[2], s[3]);
            for i in 0..64 {
                let (f, g) = match i {
                    0..=15 => ((b & c) | ((!b) & d), i),
                    16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                    32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | (!d)), (7 * i) % 16),
                };
                let tmp = d;
                d = c;
                c = b;
                b = b
                    .wrapping_add(
                        a
                            .wrapping_add(f)
                            .wrapping_add(K[i])
                            .wrapping_add(m[g])
                            .rotate_left(S[i]),
                    );
                a = tmp;
            }
            s[0] = s[0].wrapping_add(a);
            s[1] = s[1].wrapping_add(b);
            s[2] = s[2].wrapping_add(c);
            s[3] = s[3].wrapping_add(d);
        }
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes());
        }
        out
    }
    md5_rust(bytes)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

fn ground(rel: &str) -> Vec<u8> {
    let p = Path::new(ground_lit_1()).join(rel);
    read(&p)
}

// ---------------------------------------------------------------------------
// Test 1: ground pair identity — the two C faces (md5 + size).
// ---------------------------------------------------------------------------
#[test]
fn ground_pair_identity() {
    let cc = ground("network_inspectors/perf_monitor/perf_monitor.cc");
    let h = ground("network_inspectors/perf_monitor/perf_monitor.h");
    // cc: 654 L / 17985 B / md5 2dc74bafc79647fac418b81285c39608
    // h:   72 L /  2289 B / md5 3d88edb886c91fce1fbdfdc56da51b60
    assert_eq!(cc.len(), 17985);
    assert_eq!(h.len(), 2289);
    assert_eq!(md5_hex(&cc), "2dc74bafc79647fac418b81285c39608");
    assert_eq!(md5_hex(&h), "3d88edb886c91fce1fbdfdc56da51b60");

    let cct = String::from_utf8_lossy(&cc);
    assert!(cct.contains("THREAD_LOCAL PerfPegStats pmstats;")); // cc :55
    assert!(cct.contains("THREAD_LOCAL PerfConstraints* t_constraints;")); // cc :61
    assert!(cct.contains("PerfMonitor::PerfMonitor(PerfConfig* pcfg)")); // cc :159
    assert!(cct.contains("void PerfMonitor::eval(Packet* p)")); // cc :483
    assert!(cct.contains("bool PerfMonitor::ready_to_process(Packet* p)")); // cc :519
    assert!(cct.contains("TEST_CASE(\"Process timing logic\", \"[perfmon]\")")); // cc :611

    let ht = String::from_utf8_lossy(&h);
    assert!(ht.contains("class PerfMonitor : public snort::Inspector")); // h :34
    assert!(ht.contains("static bool ready_to_process(snort::Packet* p);")); // h :44
    assert!(ht.contains("inline PerfConstraints* get_constraints()")); // h :60
    assert!(ht.contains("inline bool is_flow_ip_enabled()")); // h :63
}

// ---------------------------------------------------------------------------
// Test 2: landing identity — the Rust module md5. FINALIZED LAST (the
// landing-identity chicken-and-egg law). The production file lives in
// THE master tree (the row merged at 166401aa), so the pin rides the
// master tree — TWIN PIN LAW, HOUSE_LAWS :14 (house absolute-path
// convention; the former /opt/data/wt/p3-misc worktree path was removed
// post-merge and broke this test until re-pointed here).
// ---------------------------------------------------------------------------
#[test]
fn landing_identity() {
    let bytes = read(Path::new(
        "/opt/data/snort3-rust/src/network_inspectors/perf_monitor/perf_monitor.rs",
    ));
    // 1156 L / 52067 B / md5 24c18a8d11800fa0ae477b30282bd3ff
    // (post-Class-A-task-4: PM_API InspectApiRecord + record->BaseApi
    //  bridge + 'static nin storage + load face added, ground
    //  perf_monitor.cc:576-608)
    assert_eq!(bytes.len(), 52067);
    assert_eq!(md5_hex(&bytes), "24c18a8d11800fa0ae477b30282bd3ff");
}

// ---------------------------------------------------------------------------
// Test 3: the ground cc :611-:653 "Process timing logic" TEST_CASE,
// driven VERBATIM through the port's ready_to_process seam.
//
// The C seat is `t_constraints = config->constraints;` — the port rides
// the `set_t_constraints` thread-local seat (dev. (a)).
// ---------------------------------------------------------------------------
#[test]
fn ground_test_case_process_timing_logic() {
    // cc :612-:617 the ctor/seat legs (the PerfMonModule/set_config legs
    // ride the un-landed PluginManager wall — the constraints seat is
    // driven directly, dev. (a)/(p)).
    reset_ready_state();

    // cc :622-:623
    let cons0 = PerfConstraints::default();
    set_t_constraints(cons0);

    // cc :624-:629 the ready_at lambda seat: pkth.ts.tv_sec = seconds;
    // return perfmon.ready_to_process(&p). The C mutates ONE pkth in
    // place; the twin builds a fresh header+packet per call (Miri
    // stacked-borrows: a write through pkth after the raw pointer was
    // derived from &pkth drops read permissions). Observationally
    // identical — the port reads only ts_sec, and the ready-state
    // statics (cc :521-:523) are thread-locals that persist across the
    // calls either way (dev. (h)).
    let ready_at = |seconds: i64| -> bool {
        let mut pkth = DAQ_PktHdr_t::default();
        pkth.ts_sec = seconds;
        let mut pkt = Packet::new(Vec::new(), 0);
        pkt.pkth = &pkth as *const DAQ_PktHdr_t;
        ready_to_process(Some(&pkt))
    };

    // cc :631-:633: pkt_cnt = 0, sample_interval = 0 -> ready at 0, 1.
    let mut cons = PerfConstraints::default();
    cons.pkt_cnt = 0;
    cons.sample_interval = 0;
    set_t_constraints(cons);
    assert!(ready_at(0));
    assert!(ready_at(1));

    // cc :635-:638: pkt_cnt = 2, sample_interval = 0 -> NOT ready at 2,
    // ready at 3.
    let mut cons = PerfConstraints::default();
    cons.pkt_cnt = 2;
    cons.sample_interval = 0;
    set_t_constraints(cons);
    assert!(!ready_at(2));
    assert!(ready_at(3));

    // cc :640-:644: pkt_cnt = 0, sample_interval = 2 -> NOT ready at 4,
    // ready at 8, ready at 10.
    let mut cons = PerfConstraints::default();
    cons.pkt_cnt = 0;
    cons.sample_interval = 2;
    set_t_constraints(cons);
    assert!(!ready_at(4));
    assert!(ready_at(8));
    assert!(ready_at(10));

    // cc :646-:652: pkt_cnt = 5, sample_interval = 4 -> NOT ready at 11,
    // NOT ready at 14, then three bare (&p) calls: false, false, true.
    let mut cons = PerfConstraints::default();
    cons.pkt_cnt = 5;
    cons.sample_interval = 4;
    set_t_constraints(cons);
    assert!(!ready_at(11));
    assert!(!ready_at(14));
    // cc :650-:652: the C's bare (&p) calls reuse the pkth last written
    // by ready_at(14) — the twin rebuilds an equivalent packet (ts 14)
    // in a scoped block (no write after raw-pointer derivation: Miri
    // stacked borrows).
    {
        let mut pkth = DAQ_PktHdr_t::default();
        pkth.ts_sec = 14;
        let mut pkt = Packet::new(Vec::new(), 0);
        pkt.pkth = &pkth as *const DAQ_PktHdr_t;
        assert!(!ready_to_process(Some(&pkt))); // cc :650
        assert!(!ready_to_process(Some(&pkt))); // cc :651
        assert!(ready_to_process(Some(&pkt))); // cc :652
    }
}

// ---------------------------------------------------------------------------
// Test 4: t_constraints seat read/write (cc :61, :622-:652).
// ---------------------------------------------------------------------------
#[test]
fn t_constraints_seat() {
    reset_ready_state();
    set_t_constraints(PerfConstraints::new_with(true, 7, 2, false));
    let c = t_constraints();
    assert!(c.flow_ip_enabled);
    assert_eq!(c.sample_interval, 7);
    assert_eq!(c.pkt_cnt, 2);
    assert!(!c.flow_ip_all);
}

// ---------------------------------------------------------------------------
// Test 5: the real PerfConfig defaults + constraints field (dev. (a),
// U85-item-1). Expected values re-parsed from the ground perf_module.h
// NSDMI defaults (:91-:99) + the ctor's default-constructed constraints
// (:104 `constraints = new PerfConstraints;`, whose own defaults are
// perf_module.h :79-:82) — never hand-computed (TWIN-FROM-GROUND).
// ---------------------------------------------------------------------------
#[test]
fn config_seat_defaults() {
    let cfg = PerfConfig::default();
    assert_eq!(cfg.perf_flags, 0); // perf_module.h :91 `int perf_flags = 0;`
    assert_eq!(cfg.pkt_cnt, 0); // h :92 `uint32_t pkt_cnt = 0;`
    assert_eq!(cfg.sample_interval, 0); // h :93 `unsigned sample_interval = 0;`
    assert_eq!(cfg.max_file_size, 0); // h :94 `uint64_t max_file_size = 0;`
    assert_eq!(cfg.flow_max_port_to_track, 0); // h :95 `int flow_max_port_to_track = 0;`
    assert_eq!(cfg.flowip_memcap, 0); // h :96 `size_t flowip_memcap = 0;`
    assert!(!cfg.flow_ip_all); // h :97 `bool flow_ip_all = false;`
    assert_eq!(cfg.format, snort3::network_inspectors::perf_monitor::perf_module::PerfFormat::Csv); // h :98
    assert_eq!(cfg.output, snort3::network_inspectors::perf_monitor::perf_module::PerfOutput::ToFile); // h :99
    // PerfConstraints has no PartialEq (perf_module.rs :128) — compare
    // the fields (dev. pinned). The ground ctor (:104) default-
    // constructs them (perf_module.h :79-:82).
    assert!(!cfg.constraints.flow_ip_enabled);
    assert_eq!(cfg.constraints.sample_interval, 0);
    assert_eq!(cfg.constraints.pkt_cnt, 0);
    assert!(!cfg.constraints.flow_ip_all);
    // h :104 ctor face: PerfConfig::new() (perf_module.rs :210) rides
    // the same default seat (the owned inline constraints need no heap
    // ctor/dtor — the C's h :104/:105 pair has no Rust analogue).
    let cfg2 = PerfConfig::new();
    assert_eq!(cfg2.perf_flags, cfg.perf_flags);
    assert_eq!(cfg2.pkt_cnt, cfg.pkt_cnt);
    assert!(!cfg2.constraints.flow_ip_enabled);
}

// ---------------------------------------------------------------------------
// Test 6: get_constraints / is_flow_ip_enabled (h :60-:64) +
// swap_constraints (cc :439-:445).
// ---------------------------------------------------------------------------
#[test]
fn constraints_accessors_and_swap() {
    let mut cfg = PerfConfig::default();
    cfg.constraints = PerfConstraints::new_with(false, 10, 5, true);
    let mut pm = PerfMonitor::new(&mut cfg);

    assert_eq!(pm.get_constraints().pkt_cnt, 5);
    assert!(!pm.is_flow_ip_enabled());

    // cc :439-:445: the swap face — the old value drops with the replace.
    pm.swap_constraints(PerfConstraints::new_with(true, 20, 15, false));
    assert!(pm.is_flow_ip_enabled());
    assert_eq!(pm.get_constraints().sample_interval, 20);
    assert_eq!(pm.get_constraints().pkt_cnt, 15);
    assert!(!pm.get_constraints().flow_ip_all);
}

// ---------------------------------------------------------------------------
// Test 7: get_original_constraints (cc :447-:453): the C news
// PerfConstraints(false, config->sample_interval, config->pkt_cnt,
// config->flow_ip_all).
// ---------------------------------------------------------------------------
#[test]
fn original_constraints_face() {
    let mut cfg = PerfConfig::default();
    cfg.sample_interval = 3;
    cfg.pkt_cnt = 9;
    cfg.flow_ip_all = true;
    let pm = PerfMonitor::new(&mut cfg);

    let oc = pm.get_original_constraints();
    assert!(!oc.flow_ip_enabled); // cc :451
    assert_eq!(oc.sample_interval, 3); // cc :452
    assert_eq!(oc.pkt_cnt, 9); // cc :452
    assert!(oc.flow_ip_all); // cc :452
}

// ---------------------------------------------------------------------------
// Test 8: tinit drain/reset + update_trackers keeper gate (cc :276-:309,
// :365-:423) + the DOUBLE-CPUTracker quirk (cc :285-:286 + :295-:296).
// ---------------------------------------------------------------------------
#[test]
fn tinit_update_trackers_wiring() {
    reset_ready_state();
    let mut cfg = PerfConfig::default();
    cfg.perf_flags = PERF_BASE | PERF_CPU | PERF_FLOW;
    cfg.constraints = PerfConstraints::default();
    let mut pm = PerfMonitor::new(&mut cfg);

    // is_open = true so the cc :298-:305 open-failure loop is a no-op
    // and the keeper gate / sort / DOUBLE-CPU quirk are observable.
    let mk_open = |name: &str, flag: u32| -> Option<std::rc::Rc<RefCell<Tracker>>> {
        let t = std::rc::Rc::new(RefCell::new(Tracker::new(
            name, flag, |_summary| {}, |_ts| {}, || {},
        )));
        t.borrow_mut().is_open = true;
        Some(t)
    };

    pm.tinit(
        || mk_open("base", PERF_BASE),
        || mk_open("cpu", PERF_CPU),
        || mk_open("flow", PERF_FLOW),
        || None, // the flow-IP seat stays declined (dev. (b))
    );

    // tinit does NOT sort (the C sorts only in update_trackers, cc
    // :420-:422): creation order = base, cpu, flow, then cpu AGAIN
    // (cc :295-:296 the DOUBLE-CPUTracker quirk, VERBATIM).
    let names = tracker_names();
    assert_eq!(names, vec!["base".to_string(), "cpu".to_string(), "flow".to_string(), "cpu".to_string()]);

    // update_trackers with PERF_BASE | PERF_FLOW: curr_flags =
    // BASE|CPU|FLOW. Keeper gate (cc :379): base (flag==PERF_BASE) is
    // NOT a keeper -> nuke; cpu (flag PERF_CPU not in new flags) ->
    // nuke; flow (flag PERF_FLOW in new flags, != BASE) -> keeper.
    // Re-add (cc :389-:400): PERF_BASE -> base; PERF_FLOW but curr had
    // FLOW -> no re-add. Sort (cc :420-:422) -> [base, flow].
    pm.config.perf_flags = PERF_BASE | PERF_FLOW;
    pm.update_trackers(
        || mk_open("base", PERF_BASE),
        || mk_open("flow", PERF_FLOW),
        || mk_open("cpu", PERF_CPU),
    );
    assert_eq!(tracker_names(), vec!["base".to_string(), "flow".to_string()]);

    pm.tterm();
    assert!(tracker_names().is_empty());
}

// ---------------------------------------------------------------------------
// Test 9: enable_profiling / disable_profiling (cc :455-:481) +
// get_flow_ip (cc :557-:558). The flow-IP tracker rides the seam slot.
// ---------------------------------------------------------------------------
#[test]
fn profiling_enable_disable_and_get_flow_ip() {
    reset_ready_state();
    let mut cfg = PerfConfig::default();
    cfg.perf_flags = PERF_BASE;
    let mut pm = PerfMonitor::new(&mut cfg);

    let flow_ip = std::rc::Rc::new(RefCell::new(Tracker::new(
        "flowip",
        PERF_FLOWIP,
        |_summary| {},
        |_ts| {},
        || {},
    )));
    // seat the flow-IP slot directly (the ground's tinit leg cc :291).
    seat_flow_ip(Some(flow_ip.clone()));

    // cc :455-:468: enable — the flow-IP tracker joins the vector.
    pm.enable_profiling(PerfConstraints::new_with(true, 0, 0, false));
    assert!(t_constraints().flow_ip_enabled);
    let names = tracker_names();
    assert_eq!(names, vec!["flowip".to_string()]);

    // cc :557-:558: get_flow_ip returns the SAME Rc (dev. (q)).
    let gi = pm.get_flow_ip().expect("flow ip present");
    assert!(std::rc::Rc::ptr_eq(&gi, &flow_ip));

    // cc :470-:481: disable — the tracker leaves the vector, is_open
    // clears, the slot stays (the C keeps flow_ip_tracker).
    pm.disable_profiling(PerfConstraints::new_with(false, 0, 0, false));
    assert!(!t_constraints().flow_ip_enabled);
    let names = tracker_names();
    assert!(names.is_empty());
    // get_flow_ip rides t_constraints().flow_ip_enabled (cc :558) — now
    // false -> the null arm.
    assert!(pm.get_flow_ip().is_none());

    pm.tterm();
}

// ---------------------------------------------------------------------------
// Test 10: eval counter + ready_to_process statics (cc :483-:517).
// ---------------------------------------------------------------------------
#[test]
fn eval_counter_and_statics() {
    reset_ready_state();
    let mut cfg = PerfConfig::default();
    cfg.perf_flags = PERF_BASE;
    cfg.constraints = PerfConstraints::default();
    let mut pm = PerfMonitor::new(&mut cfg);

    // A tracker that records process calls.
    let proc_count = std::rc::Rc::new(Cell::new(0u32));
    let pc = proc_count.clone();
    let trk = std::rc::Rc::new(RefCell::new(Tracker::new(
        "base",
        PERF_BASE,
        move |_summary| pc.set(pc.get() + 1),
        |_ts| {},
        || {},
    )));
    seat_trackers(vec![trk.clone()]);
    seat_flow_ip(None);

    let mut pkth = DAQ_PktHdr_t::default();
    pkth.ts_sec = 1; // set BEFORE the raw-pointer derivation (Miri
                     // stacked borrows: a write after &pkth is derived
                     // drops read permissions).
    let mut pkt = Packet::new(Vec::new(), 0);
    pkt.pkth = &pkth as *const DAQ_PktHdr_t;

    // cc :496-:513: pkt_cnt = 0 -> ready every packet -> process each.
    set_t_constraints(PerfConstraints::new_with(false, 0, 0, false));
    pm.eval(Some(&pkt));
    assert_eq!(proc_count.get(), 1);
    assert_eq!(pmstats().total_packets, 1); // cc :515-:516

    // cc :541-:554: pkt_cnt = 2 -> not ready until the second packet.
    reset_ready_state();
    seat_trackers(vec![trk.clone()]);
    proc_count.set(0);
    set_t_constraints(PerfConstraints::new_with(false, 0, 2, false));
    pm.eval(Some(&pkt));
    assert_eq!(proc_count.get(), 0);
    pm.eval(Some(&pkt));
    assert_eq!(proc_count.get(), 1);

    // cc :496: a rebuilt packet skips the process leg (is_rebuilt leg).
    reset_ready_state();
    seat_trackers(vec![trk.clone()]);
    proc_count.set(0);
    set_t_constraints(PerfConstraints::new_with(false, 0, 0, false));
    pkt.packet_flags = PKT_REBUILT_STREAM;
    pm.eval(Some(&pkt));
    assert_eq!(proc_count.get(), 0); // cc :496 !p->is_rebuilt() false
    pkt.packet_flags = PKT_REBUILT_FRAG;
    pm.eval(Some(&pkt));
    assert_eq!(proc_count.get(), 0); // cc :496 (PKT_REBUILT_FRAG leg)

    // cc :519-:555: the None arm — cur_time advances via time(nullptr)
    // only when cur_time != 0; the fresh statics return false (cc
    // :535-:536).
    reset_ready_state();
    assert!(!ready_to_process(None));
    let (st, ct, cnt) = ready_state();
    assert_eq!(st, 0);
    assert_eq!(ct, 0);
    assert_eq!(cnt, 0);

    pm.tterm();
}

// ---------------------------------------------------------------------------
// Test 11: show transcript (cc :192-:213).
// ---------------------------------------------------------------------------
#[test]
fn show_transcript() {
    let mut cfg = PerfConfig::default();
    cfg.perf_flags = PERF_BASE | PERF_CPU | PERF_FLOW | PERF_FLOWIP | PERF_SUMMARY;
    cfg.flow_max_port_to_track = 4;
    cfg.flowip_memcap = 1024;
    cfg.flow_ip_all = true;
    cfg.pkt_cnt = 7;
    cfg.sample_interval = 3;
    cfg.max_file_size = 4096;
    let pm = PerfMonitor::new(&mut cfg);

    let mut e = LogEngine::default();
    pm.show(&mut e);
    let t = e.transcript();
    assert!(t.contains("base")); // cc :194
    assert!(t.contains("cpu")); // cc :195
    assert!(t.contains("summary")); // cc :196
    assert!(t.contains("flow")); // cc :198
    assert!(t.contains("flow_ports")); // cc :199
    assert!(t.contains("flow_ip")); // cc :201
    assert!(t.contains("flow_ip_memcap")); // cc :202
    assert!(t.contains("flow_ip_all")); // cc :204
    assert!(t.contains("packets")); // cc :207
    assert!(t.contains("seconds")); // cc :208
    assert!(t.contains("max_file_size")); // cc :209
    assert!(t.contains("output")); // cc :211
    assert!(t.contains("format")); // cc :212
}

// ---------------------------------------------------------------------------
// Test 12: PerfMonReloadTuner faces (cc :311-:340, dev. (o)).
// ---------------------------------------------------------------------------
#[test]
fn reload_tuner_faces() {
    reset_ready_state();
    let mut cfg = PerfConfig::default();
    let pm = PerfMonitor::new(&mut cfg);

    // cc :311-:327: flow_ip_enabled=false -> the disable leg (cc
    // :323-:324), return false (cc :326).
    set_t_constraints(PerfConstraints::new_with(false, 0, 0, false));
    assert!(!perf_mon_reload_tuner_tinit(&pm, 4096));
    // cc :329-:339: flow_ip_enabled=false -> return true (cc :339).
    assert!(perf_mon_reload_tuner_tune_resources(100));

    // cc :318-:322: flow_ip_enabled=true -> the enable leg (cc :320);
    // the C returns `flow_ip_tracker->initialize(memcap)` (cc :321) —
    // CITE-ONLY (dev. (o)): the port's result face rides false (the
    // CITE-ONLY leg has no landed result).
    set_t_constraints(PerfConstraints::new_with(true, 0, 0, false));
    assert!(!perf_mon_reload_tuner_tinit(&pm, 4096));
    // cc :331-:337: flow_ip_enabled=true -> the CITE-ONLY tune leg;
    // the port's result face rides true (cc :336 `return (result ==
    // HASH_OK)` — the cite-only posture returns true, dev. (o)).
    assert!(perf_mon_reload_tuner_tune_resources(100));
}

// ---------------------------------------------------------------------------
// Test 13: the perfmonStats seat (dev. (g)) — zeroed default, no RAII
// Profile ctor seat lands.
// ---------------------------------------------------------------------------
#[test]
fn perfmon_stats_seat() {
    let s = perfmon_stats();
    assert!(s.time.is_null());
    assert!(s.memory.is_null());
}
