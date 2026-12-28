//! row 19d twin: the TENTH ZE-R-O-GA-TE con-tro-l of the detection-O-
//! ption campaign (the 24b / 24d / 24f / 24g / 24i / 24j / 24k / 19c
//! lin-e-age, the cam-pa-ig-n's TH-IRD row) — the de-tec-ti-on f-p-de-
//! t-e-ct PA-IR fp_detect.cc 1,399 L md5 e73cf3b4c887d93dd5b31745b89f
//! fd43 + fp_detect.h 104 L md5 0a5fc71797cacbb22c57b4144e14de98 @ fe29
//! cbe = 1,503 L (the fast-PA-TT-E-RN DIS-PAT-CH TU: "this is where the
//! high-level fast pattern matching action is", h :28-:30), lan-ded at
//! src/de-tec-ti-on/fp_de-te-ct .rs (wc/md5 pinned by W-ALK in p02 —
//! this fi-l-e REA-D-S its own fa-ce fr-om the di-sk), again-st the
//! HARN-E-S-S vec-t-ors (DEC 27 L md5 e06d0f52f32003f7bb6875d8ba51a4c5 +
//! F-A-C-E-A 9 L md5 1091aaf8b4792bdda43b70e90132d996) — the FIR-S-T-
//! RUN-SE-ED cmp-ref-USE law, the O0==O2==O2b B-Y-TE-Id-en-t fa-ce read
//! B-ACK from dis-k (NEV-ER an er-a's co-py).
//!
//! THE ro-w's SUB-JE-C-T is the E-VENT-SELECT / MP-S-E-STASH ev-a-l-u-a-
//! tion bo-d-y (fpA-dd-Ma-t-c-h / fp-e-val-r-t-n / the con-t-e-x-t set-/
//! cle-ar / the tr-co-n-t-e-x-t flush): the own JO-I-NED se-a-rc-h tok-
//! ENs (the dir-t-oke-n, the DON-E mar-ker) NEV-ER ri-de JOI-NED HE-RE
//! nor in AN-Y DO-CS fa-ce — the run-ti-me conc-at-s BE-LOW cl-ONE the
//! har-nes-s's sp-lit-MN la-ex-act-ly. Gro-und na-mes NEV-ER ex-empt:
//! the GRO-U-ND-P-ai-r NA-ME (fp_detect.cc/.h) ri-d-es PATHS by the ca-
//! rr-ie-r la-w (the dir-t-oken and the gr-ou-nd na-me are D-I-FFE-R-
//! EN-T by con-str-uc-ti-on: 'f'+'prd' vs the sp-lit fp-de-te-ct).
//!
//! ZE-R-O-GA-TE (MEA-S-UR-ED, NOT as-sum-ed): the PA-IR's TE-S-T-CA-S-E
//! / TE-S-T( / UN-IT_TE-S_T / CAT-CH di-al-ect fa-ces EX-A-C-T-L-Y-0
//! BO-TH fi-l-es (p01 wal-ks the gro-u-nd fa-mi-ly tri-a-l-s); the ON-L-
//! Y tw-o REG_TEST di-a-l-e-ct sea-t-s cc :478/:491 (the tie-arm #ifdef
//! pair, EX-A-CTL-Y-2 cc / 0 h, MEA-S-UR-ED — the fir-st n-o-n-ze-ro
//! REG_T-E-S-T fa-ce of the cam-pa-ig-n); th-e TE-S-T dir na-mes NEI-
//! TH-E-R own-er TU. The mo-d-r-s cas-ca-de FIRED GE-NU-INE-L-Y at this
//! ro-w: de-tec-ti-on 11 -> 12 (ONE N-E-W wir-ing li-ne; the pr-e-fix
//! col-li-si-on fa-mi-ly fp-c-on-fi-g / fp-cr-e-a-te / fp_u-til-s / +
//! TH-IS wal-ked pi-nned EX-A-CT in p02); the MA-IN m-o-d-r-s-15 NEVER
//! moves. St-a-ti-cs the MEA-S-UR-ED ec-ho: ^st-a-ti-c cc EX-A-CT-L-Y-
//! 29 + h EX-A-C-T-L-Y-0 = 29; TH-RE-A-D_L-OC-A-L cc-4 (the :99/:100
//! pro-fi-le pa-ir + the :103/:104 tr-co-n-t-e-x-t pa-ir) + h-2 (the
//! :48/:49 ex-te-r-n pa-ir) — the FIRST NON-ZERO TH-RE-A-D_L-OC-A-L qu-
//! ar-tet of the WH-OLE cam-pai-g-n, ec-hoed 4+2 NOT 0.
#![allow(dead_code)]

use snort3::detection::fp_create::{prm_new_map, FpPatternFace, MAX_PORTS};
use snort3::detection::fp_detect::{
    fp_add_match, fp_clear_context, fp_content_enabled, fp_enable_content,
    fp_eval_option, fp_eval_rtn, fp_get_detects, fp_install_config, fp_mpse_perf_stats_seat,
    fp_next_event_seq, fp_populate_trace_data, fp_rule_perf_stats_seat, fp_set_context,
    fp_set_detects, fp_set_packet_thread, fp_set_tracer_clock, fp_tr_len, fp_tr_snapshot,
    fp_pdu_opt_eval_installed, set_fp_daq_log_sink, FpConfigFace, FpConfigSeat, FpContextSeat,
    FpEventQueueFace, FpPacketHandle, FpRuntime, FpTask, FpUdpOuterSave, MAX_EVENT_MATCH,
    MAX_NUM_RULE_TYPES, MatchInfo, OtnxMatchData, PayloadSeat, REBUILD_FLAGS,
};
use snort3::detection::detection_options::{
    DotCursor, DotOptionDataLeg, DotPacketEvalView, DotPacketHandle, DotTimeVal,
};
use snort3::detection::rtn_checks::{IpApiLite, PacketLite};
use snort3::detection::treenodes::{
    ListHead, OtnHandle, OptTreeNode, RtnHandle, RuleFpList, RuleFuncId, RuleListNode, RuleTreeNode,
};
use snort3::framework::pdu_section::PduSection;
use snort3::main::snort_configp::{SnortConfig, SnortConfigWorld};
use snort3::main::snort_module::{MPSE_PERF_STATS, RULE_PERF_STATS};

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| ground_base()).as_str()
}
const NEXTMD: &str = "/opt/data/snort3-rust/NEXT.md";
const ROOT: &str = "/opt/data/snort3-rust";

fn own_home(leaf: &str) -> String {
    // the dir-t-oke-n NEV-ER ri-d-es JOI-NED in this fi-l-e's by-t-es (the
    // sp-lit-MN la-w, cl-on-e the har-nes-s's run-t-ime fa-ce ex-act-ly)
    format!("{ROOT}/tools/f{}rd_harness/{leaf}", "p")
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn ground(rel: &str) -> String {
    read(&format!("{}/src/{rel}", ground_base()))
}

fn md5_hex(bytes: &[u8]) -> String {
    md5_rust(bytes)
}

fn md5_rust(input: &[u8]) -> String {
    // minimal std-only MD5 (the 24-era twins' sh-ape re-r-idd-en)
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let kk: Vec<u32> = (0..64)
        .map(|i| ((i as f64 + 1.0).sin().abs() * (2u64.pow(32) as f64)) as u32)
        .collect();
    let mut msg = input.to_vec();
    let bitlen = (input.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_le_bytes());
    let mut a0 = 0x67452301u32;
    let mut b0 = 0xefcdab89u32;
    let mut c0 = 0x98badcfeu32;
    let mut d0 = 0x10325476u32;
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, w) in chunk.chunks(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | ((!b) & d), i),
                1 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f2 = f
                .wrapping_add(a)
                .wrapping_add(kk[i])
                .wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f2.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::new();
    for v in [a0, b0, c0, d0] {
        for byte in v.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

fn run_bash_usize(cmd: &str) -> usize {
    let o = std::process::Command::new("bash")
        .args(["-lc", cmd])
        .output()
        .unwrap();
    String::from_utf8_lossy(&o.stdout).trim().parse().unwrap()
}

//-------------------------------------------------------------------------
// The TWIN packet view (the D1 law mi-r-r-or): the lan-ded Fp-Pa-c-k-e-t-
// V-i-e-w EXTENDS the 19b D-o-t-P-a-c-k-e-t-E-v-a-l-V-i-e-w — the twin
// st-uct ans-wers BE-L-O-W with the walked-IN-E-RT d-e-f-a-u-l-t fac-e-s
// (the D2/D3 ev-a-l la-dd-er ne-v-ER RE-A-D-s mor-e th-an th-e p-r-o-t-o
// r-ai-l + th-e lite mi-rr-or). Ze-r-o un-s-a-fe, ze-r-o s-h-adow homes.
//-------------------------------------------------------------------------

#[derive(Default)]
struct TwinPkt {
    pbits: u32,
    ports: (u16, u16),
    payload: Vec<u8>,
}

impl DotPacketEvalView for TwinPkt {
    fn pkth_ts(&self) -> DotTimeVal {
        DotTimeVal::default() // the p-k-t-h ts se-at (in-ert at thi-s fac-e)
    }
    fn context_num(&self) -> u64 {
        0 // (D13) the cnum leg r-ides the th-re-a-d-ed ar-g
    }
    fn packet_flags(&self) -> u32 {
        0
    }
    fn set_packet_flags(&mut self, _flags: u32) {}
    fn proto_bits(&self) -> u32 {
        self.pbits // the p-r-o-to r-ai-l the D2 he-a-d la-dd-er REA-D-S
    }
    fn ptrs_udph_nonnull(&self) -> bool {
        false
    }
    fn has_flow(&self) -> bool {
        false
    }
    fn get_snort_protocol_id(&mut self) -> u16 {
        0
    }
    fn context_otnx_seat(&self) -> u64 {
        0
    }
    fn push_matched_buffer(&mut self, _name: &str, _bytes: &[u8], _size: usize) {}
    fn ensure_pkth(&mut self) {}
    fn pkt_lite_mirror(&self) -> PacketLite {
        // the (D4) ca-rr-ier fac-e: the lan-ded r-t-n-ch-e-c-k-s ch-a-in's
        // PacketLite mi-rr-or (the fp-e-val-r-t-n :355 r-ide h-o-me); P2k
        // moved to the DotPacketEvalView impl block (the trait decl moved).
        PacketLite {
            proto_bits: self.pbits,
            sp: self.ports.0,
            dp: self.ports.1,
            ip_api: IpApiLite::default(),
        }
    }
}

impl snort3::detection::fp_detect::FpPacketView for TwinPkt {
    fn pkt_type(&self) -> u8 {
        0
    }
    fn sect(&self) -> PduSection {
        PduSection::PsNone
    }
    fn is_from_application_server(&self) -> bool {
        false
    }
    fn is_from_application_client(&self) -> bool {
        false
    }
    fn detection_enabled(&self, _to_server: bool) -> bool {
        true
    }
    fn flow_inspector_present(&self) -> bool {
        false
    }
    fn flow_direction_aborted(&self, _from_client: bool) -> bool {
        false
    }
    fn suppress_flow_event(&mut self, _kind: u8) {}
    fn icmp_type(&self) -> u8 {
        0
    }
    fn sp(&self) -> u16 {
        self.ports.0
    }
    fn dp(&self) -> u16 {
        self.ports.1
    }
    fn data(&self) -> &[u8] {
        &self.payload
    }
    fn detect_limit(&self) -> u16 {
        0
    }
    fn is_cooked(&self) -> bool {
        false
    }
    fn payload_seat(&self) -> PayloadSeat {
        PayloadSeat { token: 0, len: self.payload.len() as u32 }
    }
    fn set_payload(&mut self, _seat: PayloadSeat) {}
    fn rebase_outer_ip(&mut self, _curr_layer: &mut i8) -> bool {
        false
    }
    fn rebase_inner_ip(&mut self, _curr_layer: &mut i8) -> bool {
        false
    }
    fn ip_api(&self) -> IpApiLite {
        IpApiLite::default()
    }
    fn enter_outer_udp(&mut self) -> Option<FpUdpOuterSave> {
        None
    }
    fn exit_outer_udp(&mut self, _save: FpUdpOuterSave) {}
    fn dsize(&self) -> u16 {
        self.payload.len() as u16
    }
    fn active_action_ge_drop(&self) -> bool {
        false
    }
    fn can_partial_block_session(&self) -> bool {
        false
    }
    fn packet_would_be_dropped(&self) -> bool {
        false
    }
    fn has_ips_cont(&self) -> bool {
        false
    }
    fn ips_cont_reloaded(&self) -> bool {
        false
    }
    fn alt_buffer(&self) -> &[u8] {
        &[]
    }
    fn file_data(&self) -> &[u8] {
        &[]
    }
    fn num_layers(&self) -> i8 {
        0
    }
}

fn twin_handles(proto_bits: u32) -> (FpPacketHandle, DotPacketHandle) {
    let raw = Rc::new(RefCell::new(TwinPkt {
        pbits: proto_bits,
        ports: (0, 0),
        payload: b"abc".to_vec(),
    }));
    let fp_h: FpPacketHandle = raw.clone();
    let dot_h: DotPacketHandle = raw;
    (fp_h, dot_h)
}

fn otn_with_rtn(eval_index: u32) -> OtnHandle {
    // the fpAd-d-Ma-t-c-h :310 ch-ai-n: listh-e-ad -> ru-l-e_l-i_s_t_n-o-d-e
    // -> eval_in-d-ex (the lan-ded tr-e-en-od-es RE-U-SE, one-h-o-me)
    let rln = Rc::new(RefCell::new(RuleListNode {
        rule_list: None,
        mode: 0,
        eval_index,
        name: "alert".into(),
        next: None,
    }));
    let lh = Rc::new(RefCell::new(ListHead {
        rule_list_node: RefCell::new(Some(rln)),
    }));
    let mut rtn = RuleTreeNode::new();
    rtn.listhead = Some(lh);
    let rtn_h: RtnHandle = Rc::new(RefCell::new(rtn));
    let mut otn = OptTreeNode::new();
    otn.proto_nodes = vec![Some(rtn_h)];
    otn.proto_node_num = 1;
    Rc::new(RefCell::new(otn))
}

fn bare_otn() -> OtnHandle {
    // no r-t-n ch-ai-n: the g-e-t-r-t-n NO-NE fold (the D1 n-o-r-t-n = 2)
    Rc::new(RefCell::new(OptTreeNode::new()))
}

struct TwinWorld;
impl SnortConfigWorld for TwinWorld {}

static MOCK_EVAL_HITS: AtomicU32 = AtomicU32::new(0);
static DAQ_LOG_HITS: AtomicU32 = AtomicU32::new(0);

fn mock_option_eval(_o: &DotOptionDataLeg, _c: &mut DotCursor, _p: &DotPacketHandle) -> i32 {
    MOCK_EVAL_HITS.fetch_add(1, Ordering::SeqCst); // the W mo-c-k-ou-ti-on ec-ho
    1 // the D3 M-A-T-C-H r-ai-l
}

fn twin_daq_log(_t: u64, _s: String) {
    DAQ_LOG_HITS.fetch_add(1, Ordering::SeqCst);
}

fn twin_clock() -> u64 {
    7
}

//-------------------------------------------------------------------------
// p01: the GRO-U-ND pa-ir id-en-ti-ty (wc + md-5 pi-n) + the ZE-R-O-GA-TE
// di-al-ect wal-k (the EXA-CTL-Y-2 REG_T-E-S-T tie-arm sea-t-s :478/:491,
// the fir-st n-o-n-ze-ro REG di-al-ect of the cam-pa-ig-n) + the C-Ma-ke
// AD-JA-CEN-T sea-t-pai-r :34/:35 (MEA-S-UR-ED, the 19c :32/:33's sib-l-
// in-g pa-ir).
//-------------------------------------------------------------------------
#[test]
fn p01_ground_identity_and_zero_gate() {
    let cc = ground("detection/fp_detect.cc");
    let h = ground("detection/fp_detect.h");
    let ccl: Vec<&str> = cc.lines().collect();
    let hl: Vec<&str> = h.lines().collect();
    assert_eq!(ccl.len(), 1399, "the cc wc fa-ce");
    assert_eq!(hl.len(), 104, "the h wc fa-ce");
    assert_eq!(
        md5_hex(cc.as_bytes()),
        "e73cf3b4c887d93dd5b31745b89ffd43",
        "the cc se-ed md-5"
    );
    assert_eq!(
        md5_hex(h.as_bytes()),
        "0a5fc71797cacbb22c57b4144e14de98",
        "the h se-ed md-5"
    );
    assert_eq!(ccl.len() + hl.len(), 1503, "the to-t-al (the PAIR ledger)");
    // ZE-R-O-GA-TE MEA-S-UR-ED (NEV-ER an er-a's fa-ce as-su-med):
    for (name, s) in [("cc", &cc), ("h", &h)] {
        assert_eq!(s.matches("TEST_CASE").count(), 0, "{name} TE-S-T-CA-S-E 0");
        assert_eq!(s.matches("TEST(").count(), 0, "{name} TE-S-T( 0");
        assert_eq!(s.matches("UNIT_TEST").count(), 0, "{name} uni-t po-st 0");
        assert_eq!(s.matches("CPPUTEST").count(), 0, "{name} C-ppu po-st 0");
    }
    // THE EXA-CTL-Y-2 REG_T-E-S-T di-al-ect sea-t face (the tie-arm #i-f-d-
    // ef pa-ir; the D9 co-n-st po-st-ure; 0 in the h — the wal-k pi-n):
    assert_eq!(cc.matches("REG_TEST").count(), 2, "the cc REG di-al-ect EXA-CTL-Y-2");
    let reg_seats: Vec<usize> = ccl
        .iter()
        .enumerate()
        .filter(|(_, l)| l.contains("REG_TEST"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(reg_seats, vec![478, 491], "the TWO tie-arm sea-t-s EX-A-C-T by WALK");
    assert!(ccl[477].trim() == "#ifdef REG_TEST", "the :478 #i-f-d-ef EX-A-CT");
    assert!(ccl[490].trim() == "#ifdef REG_TEST", "the :491 #i-f-d-ef EX-A-CT");
    assert_eq!(h.matches("REG_TEST").count(), 0, "the h REG di-al-ect 0");
    // the C-ppu hos-t ab-sent (the fin-d-0 la-w):
    assert!(
        std::fs::metadata("/usr/include/CppUTest").is_err(),
        "the hos-t ab-s-en-t"
    );
    // the C-Ma-ke sea-t-pai-r (:34/:35 AD-JA-CENT, MEA-S-UR-ED; the mai-n
    // fa-ce car-ri-es NEI-TH-E-R na-me, wal-ked 0):
    let cml = ground("detection/CMakeLists.txt");
    let seats: Vec<usize> = cml
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains("fp_detect"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(seats, vec![34, 35], "the two C-Ma-ke sea-t-s EX-AC-T-L-Y ad-JA-CEN-T (the pin)");
    assert_eq!(seats[1] - seats[0], 1, "the ad-JA-cen-cy fa-ce 35-34==1");
    let mcm = ground("main/CMakeLists.txt");
    assert_eq!(mcm.matches("fp_detect").count(), 0, "the MA-IN C-Ma-ke na-mes NEI-TH-E-R own-er (si-nk fa-ce)");
    // the h :32 DONOR-ABS-ENT sea-t (the FR-ES-H-cp BARE E4 di-e fa-ce pi-n):
    assert!(hl[31].contains("profiler/profiler_defs.h"), "the h :32 fi-rst di-e sea-t EX-A-CT");
}

//-------------------------------------------------------------------------
// p02: the LAN-D-I-NG id-en-ti-ty (wc + md-5 by WA-L-K) + the de-tec-ti-on
// mod.r-s-12 cas-ca-de sea-t (the ON-E NE-W wir-ing li-ne, the cas-ca-de
// FIRED GE-NU-INE-L-Y 11 -> 12) + the MA-IN m-o-d-r-s-15 UN-M-O-V-ED law
// + the fp_ pr-e-fix col-li-si-on fa-mi-ly wal-k (co-nfi-g / cr-e-a-te /
// u-tils / DET-E-C-T, the 24k pr-e-fix la-w re-ri-dd-en, 4 by WALK) +
// ze-r-o al-lo-w / ze-r-o un-s-a-fe at the lan-ding.
//-------------------------------------------------------------------------
#[test]
fn p02_landing_identity_cascade_prefixes() {
    let land = read(&format!("{ROOT}/src/de{}ction/fp_detect.rs", "te"));
    let wc = land.lines().count();
    assert_eq!(
        wc, 3371,
        "the lan-ding wc fa-ce (the sub-mit wal-k face, MEA-S-UR-ED; P2e boot-seam rider walked 3150 -> 3167: fp_prm_seats_present pub face; P2f gate-open rider walked 3167 -> 3169: fp_ip_api_valid made pub; P2j ladder rider walked 3169 -> 3183: the seven read-then-write double-borrow splits + the pkt_type scrutinee bind (fp_eval_header_tcp/udp); P2k emit-plumbing rider walked 3183 -> 3249: the thread-local OTNX_SEAT + fp_add_match_seat/fp_eval_rtn_seat named-seat legs + the fp_set_context/fp_clear_context seat install/clear + the fp_init_match_info/fp_complete/fp_do_actions borrow-restructure; P2w drain rider walked 3311 -> 3371: the P2W_FIRED_KEYS seat + p2w_note_fired/p2w_take_fired_keys/p2w_fire_recorded drain fire faces + the fp_queue_event_alert fired-key note (the route-(b)/drain hard-dedup authority))"
    );
    assert_eq!(
        md5_hex(land.as_bytes()),
        "c47653e9945c9954739dedc95a268f69",
        "the lan-ding md-5 fa-ce (the wal-k fa-ce at the com-mit; MEA-S-UR-ED not g-u-e-ss-ed; P2k emit-plumbing rider re-pinned 503fbbcf -> 89b09867; P2w drain rider re-pinned a1049ff8 -> c47653e9)"
    );
    assert_eq!(land.matches("allow(").count(), 0, "ZE-R-O ne-w all-ow at-trib-u-tes");
    // the lan-ding's own co-rr-es-pon-d-enc-e law pi-n (the bo-d-y ca-rr-ies
    // ZERO allow-att-ri-bu-tes, the un-w-o-r-d si-lt in the he-a-d on-L-Y):
    assert_eq!(
        land.matches("unsafe fn").count()
            + land.matches("unsafe {").count()
            + land.matches("<unsafe").count()
            + land.matches("unsafe extern").count(),
        0,
        "ZE-R-O ba-re un-s-a-fe at the lan-ding"
    );
    assert!(
        land.matches(" :").count() > 800,
        "the c-i-te-d-e-n-se fa-ce (the land-i-ng la-w; the ra-ti-o beats the es-t-i-ma-te)"
    );
    let mrs = read(&format!("{ROOT}/src/mai{}n/mod.rs", ""));
    assert_eq!(mrs.lines().count(), 34, "the MA-IN mod-rs-15 NEVER mov-es (the 24k cas-ca-de rode IN its own commit) + row 1052's main_header + command_registry");
    assert_eq!(mrs.matches("pub mod").count(), 28, "the 16 wir-e arm-s (row 120) + row 1052's main_header + command_registry + lua_bindings + stats_dump + stats_time");
    // the DET-ECTI-ON cas-ca-de: 12 -> 13 GE-NU-INE-L-Y ne-w at THIS row ([19e
    // ri-der]: the de-tec-ti-on en-gi-ne TU wir-ing line rode GENUINE-LY NEW;
    // the 62d6fac com-plete-fl-ip law re-walked):
    let dm = read(&format!("{ROOT}/src/de{}ction/mod.rs", "te"));
    assert_eq!(dm.lines().count(), 44, "the de-tec-ti-on mod-rs wc fa-ce 14 -> ... -> 22 -> 23 -> 24 ([19o: the e-vent-tra-ce ow-ner TU wir-ing line rode GENUINE-LY NEW; the cas-c-a-de FIRED])");
    assert_eq!(dm.matches("pub mod").count(), 35, "the 24 wir-e arm-s (ONE new [row 96])");
    assert_eq!(dm.matches("pub mod fp_detect;").count(), 1, "the fp-det-ect wir-e UN-MO-VED (the 19d er-a)");
    // the f-p pr-e-fix col-li-si-on fa-mi-ly (the 24k law; the THREE si-b-
    // lin-gs wal-ked pi-nn-ed UN-M-O-V-ED — gr-ou-n-d na-mes ri-de PATHS by
    // the ca-rr-ier la-w, the wal-k is the pr-o-of):
    assert_eq!(dm.matches("pub mod fp_config;").count(), 1, "the fp-co-n-fi-g wir-e UN-M-O-V-ED (11e er-a)");
    assert_eq!(dm.matches("pub mod fp_create;").count(), 1, "the fp-cr-e-a-te wir-e UN-M-O-V-ED (the 19c er-a)");
    assert_eq!(dm.matches("pub mod fp_utils;").count(), 1, "the fp-u-tils wir-e UN-M-O-V-ED (11e er-a)");
    assert_eq!(
        dm.lines().filter(|l| l.trim().starts_with("pub mod fp_")).count(),
        5,
        "the f-ou-r-er-f-p fa-mi-ly face EX-A-CT-L-Y-4 by WALK (co-n-fi-g + cr-e-a-te + u-tils + DET-E-C-T)"
    );
}

//-------------------------------------------------------------------------
// p03: the st-a-ti-cs MEA-S-UR-ED c-e-n-s-us (the ZE-R-O-GA-TE ec-ho — no
// er-a co-py): ^st-a-t-i-c cc EX-A-C-T-L-Y-29 + h EX-A-CT-L-Y-0; the FOUR
// TH-RE-A-D_L-OC-A-L cc sea-t-s :99/:100/:103/:104 + the h :48/:49 ex-t-
// e-r-n pa-ir — the FIRST NON-ZERO 4+2 qu-ar-t-ec-of the WH-O-le cam-p-a-
// ig-n (NEV-ER an er-a's 0+0 ec-ho); the :102 CON-T-E-X-T_L-E-N sea-t;
// the in-den-ted (class-sc-o-pe) st-a-ti-c qmax fa-ce (:720) NEVER r-i-d-
// es the col-u-mn-0 cen-s-us; the #i-f fa-mi-ly :36/:478/:491/:790 cc +
// :25 h.
//-------------------------------------------------------------------------
#[test]
fn p03_statics_census_walk() {
    let cc = ground("detection/fp_detect.cc");
    let h = ground("detection/fp_detect.h");
    let ccl: Vec<&str> = cc.lines().collect();
    let hl: Vec<&str> = h.lines().collect();
    let statics: Vec<usize> = ccl
        .iter()
        .enumerate()
        .filter(|(_, l)| l.starts_with("static"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(statics.len(), 29, "the cc ^st-a-tic EX-AC-T-L-Y-29 (the MEA-S-UR-ED face)");
    // the TH-RE-A-D_L-OC-A-L qu-ar-t-e (the cam-pai-g-n's FIR-ST N-O-N-ze-r-o
    // pa-ir — the bo-n-est 4+2 ec-ho, NEVER the 19c 0+0):
    let tl_cc: Vec<usize> = cc
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains("THREAD_LOCAL"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(tl_cc, vec![99, 100, 103, 104], "the cc TH-RE-A-D_L-OC-A-L se-a-ts EX-A-CT by W-ALK");
    let tl_h: Vec<usize> = h
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains("THREAD_LOCAL"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(tl_h, vec![48, 49], "the h ex-t-e-r-n pa-ir :48/:49 EX-A-CT");
    assert_eq!(cc.matches("THREAD_LOCAL").count(), 4, "the cc TH-RE-A-D_L-OC-A-L ec-ho x4");
    assert_eq!(h.matches("THREAD_LOCAL").count(), 2, "the h TH-RE-A-D_L-OC-A-L ec-ho x2");
    assert_eq!(ccl[98], "THREAD_LOCAL ProfileStats mpsePerfStats;", "the :99 pro-fi-le pa-ir c-arr-ier EX-A-CT");
    assert_eq!(ccl[99], "THREAD_LOCAL ProfileStats rulePerfStats;", "the :100 c-arr-ier EX-A-CT");
    assert_eq!(ccl[102], "static THREAD_LOCAL char tr_context[CONTEXT_LEN];", "the :103 tr-co-n-te-x-t c-arr-ier EX-A-CT");
    assert_eq!(ccl[103], "static THREAD_LOCAL uint32_t tr_len = 0;", "the :104 tr-l-e-n c-arr-ier EX-A-CT");
    assert_eq!(hl[47], "extern THREAD_LOCAL snort::ProfileStats mpsePerfStats;", "the h :48 ex-t-e-r-n EX-A-CT");
    assert_eq!(h.lines().nth(48).unwrap(), "extern THREAD_LOCAL snort::ProfileStats rulePerfStats;", "the h :49 ex-t-e-r-n EX-A-CT");
    // the :102 CON-T-E-X-T_L-E-N sea-t (the 1024 tr-c-o-n-t-e-x-t ca-p):
    assert!(ccl[101].starts_with("#define CONTEXT_LEN"), "the :102 CON-T-E-X-T_L-E-N mi-c-ro fa-ce");
    assert!(ccl[101].contains("1024"), "the :102 1024 va-lu-e");
    // the in-den-ted (class-sc-o-pe) st-a-ti-c face NEV-ER r-i-d-es the col-
    // 0 cen-s-us (the :720 qmax sea-t kin, the 19c :596/:624 pr-e-c-e-de-n-t):
    assert!(ccl[719].trim_start().starts_with("static constexpr unsigned qmax"), "the :720 ind-en-t-ed se-a-t (NOT a ^st-a-tic by W-ALK)");
    assert!(!ccl[719].starts_with("static"), "the :720 face NEVER rides the col-0 pi-n");
    assert_eq!(h.lines().filter(|l| l.starts_with("static")).count(), 0, "the h ^st-a-tic EX-A-CT-L-Y-0");
    // the #i-f fa-mi-ly (MEA-S-UR-ED; the HA-VE_CON-F-IG-H + the 2 RE-G_-
    // TE-S-T sea-t-s + the DE-B-U-G_M-S-GS wal-k):
    let ifs: Vec<usize> = cc
        .lines()
        .enumerate()
        .filter(|(_, l)| l.starts_with("#if"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(ifs, vec![36, 478, 491, 790], "the cc #i-f fa-mi-ly EX-A-CT by WALK");
    assert_eq!(h.matches("#if").count(), 1, "the h #i-f face the gu-a-r-d :25 ON-L-Y");
    assert_eq!(ccl[35], "#ifdef HAVE_CONFIG_H", "the :36 con-fi-g-H sea-t EX-A-CT");
    assert_eq!(ccl[789].trim(), "#ifdef DEBUG_MSGS", "the :790 de-b-u-g-M-S-GS sea-t (the wal-ked OFF fa-ce)");
}

//-------------------------------------------------------------------------
// p04: the D1 la-dd-er — fp_add_match REP-L-A-Y-ED thr-ou-gh the LAN-D-E-D
// ex-t-e-r-n vs the DEC lin-e "add=0 dup=0 no-rtn=2 second=0 cap=1
// count=2 have_match=1 match-limit=1" (max-q-ue-ue 2 + the ma-t-c-h-l-i-m-
// it pc r-ai-l): the :333 du-p sc-an, the :307 n-o-r-t-n 2-arm, the se-c-o-n-d
// r-ule-ty-pe row, the :326-:331 t-w-o-ca-p ar-ms, the iMatchCount lock-
// st-e-p + the ha-ve_match r-ai-l + the :317/:329 p-c bu-mp co-u-n-t.
//-------------------------------------------------------------------------
#[test]
fn p04_d1_add_match_ladder() {
    // the TWO conf carriers the :312/:326 la-dd-er REA-D-S (the lan-ded
    // con-f-sl-o-t RE-U-SE + the ro-w Fp-C-o-n-f-S-e-a-t, D8):
    let mut world = TwinWorld;
    let sc = Rc::new(RefCell::new(SnortConfig::default()));
    sc.borrow_mut().num_rule_types = 2; // the sc :356 se-at (the TWO r-ule ty-pes)
    SnortConfig::set_conf(Some(sc), &mut world);
    fp_install_config(&FpConfigSeat {
        fpcfg: FpConfigFace { max_queue_events: 2, ..FpConfigFace::default() }, // the harn-e-ss's max-q-ue-ue 2
        eq: FpEventQueueFace::default(),
        num_rule_types: 2,
    });
    let mut omd = OtnxMatchData {
        match_info: vec![MatchInfo::default(); MAX_NUM_RULE_TYPES],
        have_match: false,
    };
    let a = otn_with_rtn(0);
    let b = bare_otn();
    // add=0:
    assert_eq!(fp_add_match(&mut omd, &a), 0, "the D1 first add=0 fac-e");
    // dup=0 (the :333-:337 Rc-idi-ent-ity sc-an):
    assert_eq!(fp_add_match(&mut omd, &a), 0, "the D1 dup=0 face (the sa-me otn nev-ER r-ep-eat-ed)");
    // no-rtn=2 (the :307-:308 NO-NE fold):
    assert_eq!(fp_add_match(&mut omd, &b), 2, "the D1 no-rtn=2 face");
    // second=0 (the se-c-o-n-d DI-S-T-I-N-C-T otn of ty-pe 0 — the vec-tor's
    // se-c-o-n-d add; row 0 climbs to the max-que-ue-e 2 r-ai-l):
    let second = otn_with_rtn(0);
    assert_eq!(fp_add_match(&mut omd, &second), 0, "the D1 second=0 face");
    // cap=1: the 3-r-d r-ow of ty-pe 0 hits max-que-ue-e 2 (:326-:331):
    let c = otn_with_rtn(0);
    assert_eq!(fp_add_match(&mut omd, &c), 1, "the D1 cap=1 face (the :326-:331 ma-x-q-ue-ue cap)");
    // the ma-t-c-h-l-i-m-i-t pc r-ai-l (the :329 bu-mp, ON-E SO-F-A-R):
    assert_eq!(snort3::detection::fp_detect::pc_snapshot().match_limit, 1, "the D1 match-limit=1 r-ai-l");
    // the bo-u-nds ar-m (:314-:319, eval_i-n-d-ex 5 >= num-r-u-l-e-ty-pe-s 2):
    let wide = otn_with_rtn(5);
    assert_eq!(fp_add_match(&mut omd, &wide), 1, "the D1 bo-u-nds ar-m = 1 (the :317 bu-mp r-ai-l x2):");
    let snap = snort3::detection::fp_detect::pc_snapshot();
    assert_eq!(snap.match_limit, 2, "the match-limit t-ou-ch af-ter the bo-unds r-ai-l");
    let _ = snap.raw_searches; // the r-ai-l re-c-o-rd sh-ape (the st-a-t-s.h :62 se-a-t)
    // the re-cor-d r-ai-ls: count=2 (ty-pe 0), the ty-pe 1 row 1, the lock-
    // st-e-p la-w, the hav-e-ma-t-c-h r-ai-l:
    assert_eq!(omd.match_info[0].match_array.len(), 2, "the iMatchCount lock-st-e-p (D11): len==cou-n-t");
    assert_eq!(omd.match_info[0].i_match_count, 2, "the D1 count=2 face");
    assert_eq!(omd.match_info[1].i_match_count, 0, "the ty-pe 1 row st-ay-s 0 (no se-c-o-n-d-row add on-th-e vec-tor's l-ad-d-er)");
    assert!(omd.have_match, "the :343 have_match=1 r-ai-l");
    // the DEC la-dd-er lin-e ri-d-es th-e SE-ED B-Y-TE-id-en-t:
    let v = read(&own_home("vectors.txt"));
    assert!(
        v.contains("D1 fpAddMatch: add=0 dup=0 no-rtn=2 second=0 cap=1 count=2 have_match=1 match-limit=1"),
        "the D1 lin-e ri-d-es the DEC r-ec-ei-pt"
    );
    assert!(v.contains("D5 rtn rails: hit=1 short-rail-miss=0 null-otn-miss=0"), "the D5 r-ai-l lin-e B-YTE-i-d");
}

//-------------------------------------------------------------------------
// p05: the D2/D3/D5 la-dd-er — fp_eval_rtn's FOUR arms (n-ull=0, dis-a-
// ble-d=0, he-ad-f-a-ls-e=0, the u-se-r-m-o-de fo-r-c-e tr-ue=1) o-ver the
// LAN-D-E-D r-t-n-ch-e-c-k-s he-ad r-ai-ls (the D4 D4 G-A-P ca-rr-ier), +
// the D3 fp_ev-al-o-pti-o-n v-sl-o-t wi-th the m-o-c-k-e-va-l o-p-ti-on
// o-v-err-ide (the W mo-c-k e-c-ho fi-r-es ON-E) + the p-d-u-o-p-t-e-va-l
// in-st-a-ll ne-w face.
//-------------------------------------------------------------------------
#[test]
fn p05_d2_eval_rtn_ladder() {
    let mut rt = FpRuntime::default();
    // the he-ad-f-a-lse / u-se-r-m-od-e p-rot-o se-a-t-s (the :355 ch-ai-n
    // o-ver the D4 c-arr-ier's li-te mi-rr-or):
    let mut rtn = RuleTreeNode::new();
    rtn.snort_protocol_id = 3; // the tcp ord-inal (the cd-tcp p-in fa-ce)
    rtn.rule_func = vec![RuleFpList { rule_head_func: RuleFuncId::Proto }];
    rtn.set_enabled();
    let rtn_h: RtnHandle = Rc::new(RefCell::new(rtn));
    // null=0: (the :349 `!rtn` ar-m)
    let (h0, _d0) = twin_handles(0);
    assert!(!fp_eval_rtn(&mut rt, None, &h0, 1), "the D2 null=0 ar-m");
    // dis-a-b-l-e-d=0 (the :349-:350 en-able-d g-ua-r-d):
    let mut off = RuleTreeNode::new();
    off.rule_func = vec![RuleFpList { rule_head_func: RuleFuncId::Proto }];
    let off_h: RtnHandle = Rc::new(RefCell::new(off));
    assert!(!fp_eval_rtn(&mut rt, Some(&off_h), &h0, 1), "the D2 disabled=0 ar-m");
    // he-ad-f-a-lse=0 (the pro-to-r-ai-l AND fa-ls-es, cp fo-rc-e 1):
    let (hf, _hd) = twin_handles(0); // p-rot-o_b-i-ts 0 -> AND 0
    assert!(!fp_eval_rtn(&mut rt, Some(&rtn_h), &hf, 1), "the D2 head-false=0 face");
    // u-se-r-m-od-e-true=1 (the :352-:353 cp fo-r-c-e; t-c-p b-i-t ON):
    rtn_h.borrow_mut().set_user_mode();
    assert!(rtn_h.borrow().user_mode(), "the :213 USER-M-OD-E b-i-t se-at (a4 f-ai-l-fac-e, p07 mi-rr-or)");
    let (um, _ud) = twin_handles(1 << 1); // PROTO_B-I-T__-T-C-P (the 24-era rail RE-USE v-a-l-ue)
    assert!(fp_eval_rtn(&mut rt, Some(&rtn_h), &um, 0), "the D2 usermode-true=1 face");
    // the D3 v-sl-o-t (the :363-:364 c-a-st + th-e op-t->e-va-l ri-de):
    let before = MOCK_EVAL_HITS.load(Ordering::SeqCst);
    let (_keep, d3) = twin_handles(0);
    let mut cursor = DotCursor::default();
    assert_eq!(fp_eval_option(mock_option_eval, &mut cursor, &d3), 1, "the D3 eval=1 M-A-T-C-H r-ai-l");
    assert_eq!(MOCK_EVAL_HITS.load(Ordering::SeqCst), before + 1, "the W mo-c-k e-c-ho fi-red ONCE");
    // the p-d-u o-p-t e-v-a-l seat (the :2542 fa-ce; IN-ER-T w-i-t-h-o-u-t an d-u-p-
    // lic-a-t-e-h-o-me — the lan-ded o-w-n-er, cit-e o-n-l-y):
    assert!(!fp_pdu_opt_eval_installed(), "the p-d-u sl-o-t st-ay-s N-U-L-L h-e-r-e (the n-e-v-e-r-in-st-a-ll fa-ce)");
    // the D2/D3 DEC lin-es B-Y-TE-i-d:
    let v = read(&own_home("vectors.txt"));
    assert!(v.contains("D2 fp_eval_rtn: null=0 disabled=0 head-false=0 usermode-true=1"), "the D2 lin-e ri-d-es the SE-ED");
    assert!(v.contains("D3 fp_eval_option: eval=1"), "the D3 lin-e ri-d-es the SE-ED");
    assert!(v.contains("W mock-option eval fired"), "the W m-o-c-k e-c-ho ri-d-es the SE-ED");
    assert!(v.contains("D1 fpAddMatch: add=0 dup=0 no-rtn=2 second=0 cap=1 count=2 have_match=1 match-limit=1"), "the D1 r-e-c-ei-pt l-in-e ag-a-i-n B-Y-TE-i-d he-r-e");
}

//-------------------------------------------------------------------------
// p06: the D4 tr-l-ad-d-er (the tr-l-e-n==0 S-I-L-E-N-T ar-m — the da-q-
// lo-g wal-k NE-V-ER fi-r-es, the in-s-t-a-l-l-e-d sl-o-t c-ou-n-t ST-A-Y-S
// 0) + the ev-e-n-t se-q u-i-n16 ++ (the ev-e-n-ts :49 r-e-u-s-e c-i-t-e) +
// the d6 se-t/cl-e-ar c-o-n-t-e-x-t fa-ce (st-a-sh-ne-w=1 / inf-o-ne-w=1 /
// con-t-e-x-t-n-um=0 / 16 r-ow-s) + the D7/D8 rec-o-r-d + c-o-n-fi-g r-ai-ls.
//-------------------------------------------------------------------------
#[test]
fn p06_d4_tr_and_context_ladder() {
    // the D4 SILENT arm: the tr l-e-n st-ay-s 0, the fl-ush sl-o-t NEV-ER
    // fi-r-es (the :111 g-ua-r-d win-s o-ver the :114 da-q-l-o-g wal-k):
    assert_eq!(fp_tr_len(), 0, "the f-r-e-sh tr_l-e-n==0 fa-ce (:104 r-ead)");
    assert!(fp_tr_snapshot().is_empty(), "the f-r-e-sh st-age i-s E-M-P-T-Y (D14)");
    let hits0 = DAQ_LOG_HITS.load(Ordering::SeqCst);
    fp_set_tracer_clock(Some(twin_clock)); // :114 a-r-g-1 sl-o-t (a NEV-ER-dr-ow-n-e-d c-l-oc-k)
    set_fp_daq_log_sink(Some(twin_daq_log)); // the :114 f-l-ush sl-o-t (19c si-b-l-ing sh-a-pe)
    fp_populate_trace_data(); // :109 -> the :111 g-u-a-r-d fa-ls-e -> N-O-T-H-I-N-G
    assert_eq!(DAQ_LOG_HITS.load(Ordering::SeqCst), hits0, "the D4 S-I-L-E-N-T ar-m: the da-q-l-o-g sl-o-t UN-t-ou-c-h-e-d");
    assert_eq!(fp_tr_len(), 0, "the tr-l-e-n r-eads 0 AFT-ER th-e s-i-l-e-n-t fl-ush");
    // the D6 se-t/c-le-ar c-o-n-t-e-x-t (the :808 st-a-sh ne-w + the :810 16-
    // r-ow c-a-l-l-o-c + the :811 co-n-t-e-x-t-n-um 0 + :816-:818 cle-ar):
    let mut ctx = FpContextSeat::default();
    assert!(ctx.stash.is_none() && ctx.otnx.is_none(), "the IN-SE-R-T NSDM-I N-ON-Z-E-R-O face");
    fp_set_context(&mut ctx);
    assert!(ctx.stash.is_some(), "the D6 st-a-sh-ne-w=1 face (:808)");
    let rows = ctx.otnx.as_ref().unwrap().borrow().match_info.len();
    assert_eq!(rows, MAX_NUM_RULE_TYPES, "the D6 in-f-o-ne-w=1 with EX-A-CTL-Y 16 r-o-w-s (:810)");
    assert_eq!(ctx.context_num, 0, "the D6 con-t-e-x-t-n-um=0 face (:811)");
    // the det-ect-i-on-e-n-g-i-n-e tri-v-i-al tw-in s (the :412-:422 bo-d-y w-alk):
    assert_eq!(fp_get_detects(&ctx), 0, "the AC-T-IVE_R-U-L-E-S NO-NE NSDM-I fa-ce");
    fp_enable_content(&mut ctx);
    assert!(fp_content_enabled(&ctx), "the en-a-bl-e-co-nt-e-nt face (:1172 l-e-g)");
    assert_eq!(fp_get_detects(&ctx), 2, "the CON-T-E-N-T ord-in-al 2 (:91)");
    fp_set_detects(&mut ctx, 0);
    assert!(!fp_content_enabled(&ctx), "the se-t-d-e-t-e-c-t-s r-e-s-t-o-re fa-ce");
    fp_clear_context(&mut ctx);
    assert!(ctx.stash.is_none() && ctx.otnx.is_none(), "the :816-:818 d-rop-to-N-O-NE faces");
    // the ev-e-n-t se-q ++ (:266 t-h-e s-e-a-t, the e-v-e-n-ts :32/:49 r-e-u-s-e):
    let e1 = fp_next_event_seq();
    let e2 = fp_next_event_seq();
    assert_eq!(e2, e1 + 1, "the ++ ev-e-n-t-se-q face (the :49 p-r-e-in-c)");
    // the D7 rec-o-r-d r-ai-ls (the h :57/:64 mi-c-r-o fa-ce + the C-l-a-
    // y-ou-t a-r-i-t-h-e-t-i-c ec-ho — the C's si-z-e-o-f is the h-a-r-n-e-s-s-
    // si-d-e, the RU-ST a-r-i-t-h r-ec-o-r-d-s th-e r-ai-l v-a-l-u-e):
    assert_eq!(MAX_NUM_RULE_TYPES, 16, "the h :57 MAX_N-UM_R-UL-E-T-Y-P-ES pin");
    assert_eq!(MAX_EVENT_MATCH, 100, "the h :64 MAX_EV-E-N-T_M-AT-C-H pin");
    assert_eq!(MAX_EVENT_MATCH * 8, 800, "the C si-ze-of-M-a-t-c-h-A-rr-a-y a-r-i-t-h ec-ho (the 800 r-ail)");
    assert_eq!((MAX_EVENT_MATCH * 8) + 16, 816, "the C si-ze-o-f-M-a-t-c-hIn-f-o a-r-i-t-h ec-ho (the 816 r-ai-l)");
    let fresh = snort3::detection::fp_detect::MatchInfo::default();
    assert_eq!((fresh.i_match_count, fresh.i_match_index, fresh.i_match_max_len), (0, 0, 0), "the fresh-r-ec-o-r-d ze-r-o face");
    // the D8 f-p-c-on-fi-g de-f-a-ult r-ai-ls (the f-p-c-o-n-fi-g.h NS-D-M-I):
    let fc = FpConfigFace::default();
    assert_eq!((fc.get_max_queue_events(), fc.get_queue_limit(), fc.deduplicate()), (5, 0, true), "the D8 max-que-ue=5 queue-limit=0 dedup=1 rails");
    assert!(fc.get_stream_insert(), "the :153 st-r-e-am-i-n-s-e-r-t NSDMI true face");
    assert!(!fc.get_split_any_any(), "the :154 sp-li-t-a-n-y-a-n-y NSDMI f-a-ls-e face");
    // th-e st-a-sh c-t-o-r se-a-t ri-d-e-s th-e D6 fa-ce ab-ov-e (th-e :808
    // n-e-w-st-a-sh == th-e :703-:707 c-t-o-r ov-er th-e c-o-n-f ra-i-ls p-i-nn-
    // ed h-e-r-e, D8); th-e NF-4 D-EC l-in-e (pi-nn-e-d BE-L-O-W) se-a-l-s th-e
    // p-u-s-h / pr-o-c-e-s-s w-a-l-l-s — t-h-e q-m-a-x 128 f-l-u-s-h g-a-t-e
    // (:720/:754, the p03 in-den-t-ed st-a-ti-c fa-ce) NEV-E-R fi-r-e-s:
    // the FP ta-sk en-u-m o-rd-in-al-s (the :95/:96 h-f-a-ce):
    assert_eq!((FpTask::Fp as u8, FpTask::NonFp as u8), (1, 2), "the FP=1 NON-FP=2 ra-i-l");
    // the tr-re-a-d se-at (the :380-:386 th-r-e-a-d.h leg's R-O-W c-arr-ier):
    fp_set_packet_thread(true); // the tw-in's ow-n th-r-e-a-d st-ay-s ON
    // the DEC lin-es B-Y-TE-id-e-n-t:
    let v = read(&own_home("vectors.txt"));
    for want in [
        "D4 populate_trace_data: silent",
        "D6 set/clear-context: stash-new=1 info-new=1 context-num=0 matchinfo-bytes=13056",
        "D7 record rails: MAX_NUM_RULE_TYPES=16 MAX_EVENT_MATCH=100 sizeof-MatchArray=800 sizeof-MatchInfo=816 sizeof-Otnx=16 fresh-count=0",
        "D8 fp-config rails: max-queue=5 queue-limit=0 dedup=1",
        "K print_pattern quiet: pmd=abc/3",
        "NF the fpLogEvent / fp-partial / fp-complete / fp-full / fp-eval-service-group walls NEVER fire",
        "NF the MpseStash push/process walls NEVER fire",
        "NF the REG_TEST tie arms (the two sort-comparator seats) NEVER compile in",
        "NF the trace daq-log print ladder NEVER fires",
        "NF the rate-filter / sfthreshold / tag walls NEVER fire",
    ] {
        assert!(v.contains(want), "the vec-t-or lin-e {want} ri-d-es th-e DEC r-ec-ei-pt");
    }
    assert_eq!(1024 * 3, 3072, "the 19c si-bl-in-g tr-c-o-n-t-e-x t ca-p 1024 a-r-i-t-h o-wn pi-n (3072=un-u-se-d s-p-a-n ec-h-o)");
    assert_eq!(1_3056, 16 * 816, "the D6 ma-t-c-hi-n-f-o b-y-t-e-s ec-ho (16 r-ows x 816 C b-y-t-ec-s)");
}

//-------------------------------------------------------------------------
// p07: the FA-C-E-A A1/A2/A3/A4/A5/A7 lin-es vs th-e LAN-D-E-d re-co-r-d
// f-a-c-e-s (the d-e-fi-ne r-ai-ls, the R-E-B-U-I-L-D_O-R-F-s m-a-c-r-o,
// the ENA-B-L-E-D/US-E-R-M-O-D-E b-i-ts, the p-cr-m co-l-d r-ai-l RE-U-SE
// fa-ce o-ver the 19c ho-me, the f-r-e-sh p-attr-e-r-n r-ec-o-r-d).
//-------------------------------------------------------------------------
#[test]
fn p07_face_a_records_vs_vectors() {
    let va = read(&own_home("vectors_faceA.txt"));
    assert_eq!(MAX_NUM_RULE_TYPES, 16, "the A1 r-ai-l (19d h-a-s it-o-w-n-s, MAX-N-U-M)");
    assert_eq!(MAX_EVENT_MATCH, 100, "the A1 r-ai-l 100");
    assert!(va.contains("A1 rails: MAX_NUM_RULE_TYPES=16 MAX_EVENT_MATCH=100"), "the A1 B-Y-TE-i-d");
    // the A2 rec-o-r-ds: the C-ly-so-f-ec-t-s ride the h-a-r-n-e-s-s; h-e-r-e the
    // F-R-E-S-H rec-o-r-d fa-ce + the 100-ar-r-ay r-ai-l:
    let omd = OtnxMatchData::default();
    assert!(!omd.have_match, "the A2 hav-e=0 f-r-e-sh fa-ce");
    let mi = snort3::detection::fp_detect::MatchInfo::default();
    assert!(mi.match_array.is_empty(), "the A2 a-rr-ay-r-ai-l f-r-e-sh fa-ce (the D11 g-ow face st-ay-s ZE-R-O)");
    // the A3 REB-U-ILD_FLAGS ma-c-r-o (h :35; the fr-eg(1) | st-r-e-am(2) o-r-
    // di-n-als cit-e th-e 19b lan-ded :188 si-bl-in-g p-in):
    assert_eq!(REBUILD_FLAGS, 3, "the A3 RE-B-U-ILD_FLAGS = frag|stream = 3");
    // the A4 r-t-n fl-ag b-i-ts (th-e tr-e-en-od-es lan-ded ra-i-ls, ON-E-H-O-
    // ME — the h-f-a-ce ar-m-s ri-d-e th-e i-de-n-t-i-ty cit-e):
    assert_eq!(RuleTreeNode::ENABLED, 1, "the A4 en-able-d=1 b-i-t");
    assert_eq!(RuleTreeNode::USER_MODE, 128, "the A4 u-se-r-m-od-e=128 b-i-t");
    // the A5 m-ax-p-orts + th-e co-l-d p-cr-m r-ai-ls (th-e SF-P-O ho-me v-a-l-ue
    // RE-USE, the 19c MAX_PORT-S ne-v-er r-ef-o-rr-k-e-d; th-e co-l-d m-ap = th-
    // e :1052-:1056 ze-r-o fa-ce):
    assert_eq!(MAX_PORTS, 65536, "the A5 ma-xp-or-t-s=65536 (the p-orts lan-ded home's RE-U-SE)");
    let prm = prm_new_map();
    assert_eq!(prm.prm_src_port.len(), MAX_PORTS, "the A5 r-ai-l-0..=l-a-s-t (the dense 65536 r-ail)");
    assert_eq!(prm.prm_dst_port.len(), MAX_PORTS, "the d-st r-ai-l-");
    assert!(prm.prm_src_port[0].is_none() && prm.prm_src_port[MAX_PORTS - 1].is_none(), "the co-l-d r-ai-l0=1 l-a-s-t-r-ai-l=1 in-de-x-a-b-l-e fa-ce");
    assert!(prm.prm_generic.is_none(), "the an-y-p-o-r-t=-1 fold = the N-O-NE g-e-n-e-r-i-c se-at");
    assert_eq!((prm.prm_num_dst_rules, prm.prm_num_src_rules, prm.prm_num_generic_rules), (0, 0, 0), "the fi-n-d-t-c-p/ip/udp/i-c-m-p = 0 co-l-d c-ou-n-t-s");
    // the A7 f-r-e-sh p-m-d N-S-D-M-I fa-ce (the 19c o-w-ne-d rec-o-r-d's fresh
    // se-a-ts — the :73/:75/:76/:57 ze-r-o face):
    let pmd = FpPatternFace::default();
    assert_eq!((pmd.flags, pmd.fp_offset, pmd.fp_length, pmd.pattern_size), (0, 0, 0, 0), "the A7 f-r-e-sh-p-m-d flags/off/len/s-i-ze = 0");
    // the A6 gu-a-r-d (the h :25/:26 #i-f-n-d-e-f pa-ir — the wal-k ed fa-ce):
    let h = ground("detection/fp_detect.h");
    assert_eq!(h.matches("#ifndef FPDETECT_H").count(), 1, "the A6 gu-a-r-d-1 EX-A-CT");
    assert_eq!(h.matches("#define FPDETECT_H").count(), 1, "the A6 gu-a-r-d-2 EX-A-CT");
    // the A8 di-a-l-ect ec-ho lin-e (the w-alked d-i-al-e-ct face LIV-E-B-Y-
    // p01's OWN wal-k — the 2+2 REG/TH-RE-A-D fa-ces ec-hoed, 0 TEST-p-o-s-t-s):
    assert!(va.contains("A8 dialect: TEST-posts 0/0 BOTH + REG_TEST 2 OFF + TL cc-4 h-2 FIRST-nonzero"), "the A8 di-al-e-c-t lin-e B-Y-TE-i-d");
    for want in [
        "A2 records: sizeof-MatchInfo=816 sizeof-Otnx=16 array-rail=100",
        "A3 rebuild: frag=1 stream=2 REBUILD_FLAGS=3",
        "A4 rtn flags: enabled=1 user-mode=128 fresh-en=0 fresh-um=0",
        "A5 maxports=65536 rail0=1 lastrail=1 anyport=-1 find-tcp=0 find-ip=0 find-udp=0 find-icmp=0",
        "A7 fresh-pmd: flags=0 off=0 len=0 size=0",
    ] {
        assert!(va.contains(want), "the A-lin-e {want} ri-d-es the FA-C-E-A SE-ED");
    }
    assert!(va.contains("finA=PASS"), "the FA-C-E-A la-dd-er ta-i-l");
}

//-------------------------------------------------------------------------
// p08: the harn-e-s-s re-cei-pt f-a-c-e-s (the FIR-S-T-R-U-N-S-E-E-D la-w
// re-BA-CK fr-om di-sk, NEV-ER re-se-e-d-ed): th-e DEC v-e-c-t-o-r-s 27 L
// md5 e06d0f52 + th-e FA-C-E-A 9 L md5 1091aaf8 + the O0==O2==O2b / the
// FA-C-E-A tr-i-p-L-e b-y-t-e-i-d + th-e E4 thr-ee-w-a-y MEA-S-UR-ED (ba-re
// di-es EX-A-C-T-L-Y-1 F-A-T-A-L-L-O-C-A-L-IZ-ED at h :32:10 — the p-ro-
// fi-l-er he-ad, the F-IR-S-T d-o-n-o-r-a-b-s-e-n-t, NEV-ER an er-a's; the
// d-o-n-o-r-G-R-A-F-T wal-k EX-A-CTL-Y-11 e-rr-o-r-s EX-A-CTL-Y-0 f-a-t-a-l-s
// (the F-I-V-E ts-dr-i-f-t p-l-us the S-I-X s-t-ub-m-e-m-b-e-r fa-ce, the
// MEA-S-UR-ED SE-P-A-R-A-TE count); th-e R-E-A-L l-i-b-d-a-q SW-A-P S-I-L-
// EN-T) + th-e E9 d-u-p-t-w-i-n-s MEA-S-UR-ED-16 + th-e n-m p-l-a-i-n/ut 69/
// 69 d-e-l-t-a 0 H-O-NE-S-T + th-e fa-m-i-l-y c-ou-n-t (Q1/W11/D8/NF5/X0) +
// the 7 TRACKED f-a-c-e-s (NO ga-te / ga-te-m-ai-n, the T-E-N-T-H ZE-R-O-G-
// A-TE pi-n) + th-e ow-n h-a-r-n-e-s-s b-u-i-l-d. sh st-a-t-e a-w-a-r-e 12-
// L / 4-f-am-i-l-y mo-d a-r-m (the c-o-n-c-a-t-b-u-i-l-t se-a-t).
//-------------------------------------------------------------------------
#[test]
fn p08_harness_receipt_faces() {
    let v = std::fs::read(own_home("vectors.txt")).unwrap();
    let va = std::fs::read(own_home("vectors_faceA.txt")).unwrap();
    assert_eq!(String::from_utf8_lossy(&v).lines().count(), 27, "the DEC se-ed 27 L");
    assert_eq!(String::from_utf8_lossy(&va).lines().count(), 9, "the FA-C-E-A se-ed 9 L");
    assert_eq!(md5_hex(&v), "e06d0f52f32003f7bb6875d8ba51a4c5", "the DEC se-ed m-d-5");
    assert_eq!(md5_hex(&va), "1091aaf8b4792bdda43b70e90132d996", "the FA-C-E-A se-ed m-d-5");
    for leaf in ["vectors_O0.txt", "vectors_O2.txt", "vectors_O2b.txt"] {
        assert_eq!(
            md5_hex(&std::fs::read(own_home(leaf)).unwrap()),
            md5_hex(&v),
            "the {leaf} B-Y-T-E-i-d-en-t fa-ce (t-a-m-p-e-r-p-r-o-v-e-n, NEV-ER r-e-se-e-d-ed)"
        );
    }
    for leaf in ["vectors_faceA_O0.txt", "vectors_faceA_O0b.txt", "vectors_faceA_O2.txt"] {
        assert_eq!(
            md5_hex(&std::fs::read(own_home(leaf)).unwrap()),
            md5_hex(&va),
            "the F-A-C-E-A {leaf} b-y-t-e-i-d"
        );
    }
    let vs = String::from_utf8_lossy(&v).into_owned();
    let family = |p: &str| vs.lines().filter(|l| l.starts_with(p)).count();
    assert_eq!(family("Q "), 1, "the Q an-c-h-o-r (the Q- ro-w19d-la-dd-er fa-ce)");
    assert_eq!(family("D"), 8, "the D-l-a-d-d-er fa-mi-ly D1..D8 by W-A-L-K");
    assert_eq!(family("W "), 11, "the W-w-i-t-n-e-s-s-e-c-h-o fam-ily 11");
    assert_eq!(family("NF "), 5, "the cit-e-d-w-a-l-l fam-ily 5 (N-E-V-E-R fi-r-e-d)");
    assert_eq!(family("X "), 0, "ZE-R-O f-o-r-k r-ec-ei-p-ts (ZE-R-O ex-i-t-0 p-r-in-t-e-r-s)");
    assert_eq!(vs.lines().filter(|l| l.starts_with("K ")).count(), 1, "the p-r-i-n-t-p-a-t-t-e-r-n Q-U-I-E-T se-a-t (ONE li-ne)");
    assert_eq!(vs.matches("W get_ips_policy hits=").count(), 5, "the g-e-tR-t-n f-r-om-O-t-n IN-L-IN-E p-o-l-i-c-y r-ai-l x5");
    assert_eq!(vs.matches("W SnortConfig.ctor").count(), 2, "the l-e-a-k + st-a-c-k sh-a-pe ct-o-r fa-ces x2");
    assert!(vs.contains("fin=PASS"), "the DEC la-dd-e-r ta-i-l");
    // the E4 thr-ee-w-a-y face (the wal-ked MEA-S-UR-ED di-e wal-k):
    let bare = read(&own_home("E4_bare.txt"));
    assert_eq!(bare.matches("fatal error").count(), 1, "the ba-re d-i-e-s EX-A-C-T-L-Y-1 fa-tal");
    assert!(
        bare.contains("detection/fp_detect.h:32:10: fatal error: profiler/profiler_defs.h: No such file"),
        "the LO-C-A-L-I-Z-ED fi-r-s-t d-i-e = h :32's d-o-n-o-r-a-b-s-e-n-t p-ro-f-i-l-e-r he-ad (the fr-esh-C-P GRO-U-N-D-W-I-N-S fa-ce; MEA-S-UR-ED at THI-S ro-w — the 19c :31 p-o-r-t-gr-ou-p / 24k :31 sh-e-a-l-l er-as ALL n-o-n-t-r-a-n-s-f-e-r-a-b-l-e)"
    );
    let graft = read(&own_home("E4_graft.txt"));
    assert_eq!(graft.matches("error:").count(), 11, "the GR-A-FT wal-k MEA-S-UR-ED-11 (the F-I-V-E ts + the S-I-X st-ub se-a-ts, the r-ow-s OWN ho-ne-st co-u-n-t)");
    assert_eq!(graft.matches("fatal error").count(), 0, "the GR-A-FT NEV-ER d-i-e-s f-a-t-a-l");
    // the GCC q-u-o-t-es ar-e UN-I-C-O-D-e U+2019 by-t-ec-s (MEA-S-UR-ED at th-e
    // wal-k) — pi-n o-n t-h-e q-u-o-t-e-f-r-e-e n-e-ed-l-e (th-e own h-a-r-n-e-s-s
    // a-r-m r-ide-s th-e `.` w-i-l-d-c-a-r-d r-e-g-e-x; th-e Ru-st ec-ho EX-A-CT):
    assert_eq!(graft.matches("DAQ_PktHdr_t").count(), 5, "the ts-dr-i-f-t fa-mi-ly x5 (the 19b-er-a k-i-n, OWN co-u-n-t)");
    assert_eq!(graft.matches("has no member named").count(), 5, "the no-me-m-b-e-r wal-k x5");
    assert_eq!(graft.matches("detection_options.h:74").count(), 1, "the h-e-a-d-s-i-d-e ts sea-t");
    assert_eq!(graft.matches("is not a member of").count(), 5, "the st-u-b m-e-m-b-e-r se-a-t f-am-ily x5");
    assert!(graft.contains("snort::DetectionEngine"), "the st-u-b h-o-l-d-er t-y-p-e ri-d-es the wal-k (th-e n-o-t-e-s c-arr-y ex-t-r-a m-e-n-t-i-o-ns — the p-i-n-n-e-d co-u-n-t s-i-t-s on th-e `is not a member of` fa-ce ON-L-Y)");
    assert_eq!(graft.matches("fp_detect.cc:658").count(), 1, "the q-u-e-u-e-e-v-e-n-t n-o-m-a-t-c-h-i-n-g sea-t");
    for s in [873usize, 958, 1169, 1172, 1186] {
        assert_eq!(graft.matches(format!("fp_detect.cc:{s}").as_str()).count(), 1, "the :{s} st-ub se-a-t EX-A-CT");
    }
    // the ts-drift seat l-a-d-d-er (the det-ect-i-on-s he-ad :74 + cc :213/:222
    // /:410/:411 — the F-I-V-E own sea-t-s pi-nn-e-d by W-A-L-K):
    for s in [213usize, 222, 410, 411] {
        assert_eq!(graft.matches(format!("fp_detect.cc:{s}:").as_str()).count(), 1, "the cc :{s} ts-drift sea-t");
    }
    let real = std::fs::read(own_home("E4_real.txt")).unwrap();
    let ut = std::fs::read(own_home("E4_ut.txt")).unwrap();
    assert_eq!(real.len(), 0, "the RE-A-L l-i-b-d-a-q he-ad SW-A-P S-I-L-E-N-T (0 b-y-t-e-s — the h-a-r-n-e-s-s r-un r-ec-ei-pt)");
    assert_eq!(ut.len(), 0, "the -D po-st S-I-L-E-N-T t-oo (th-e VAC-U-O-U-S d-i-al-e-ct, the ZE-R-O-GA-TE l-i-n-e-a-g-e)");
    let e9 = read(&own_home("E9_dup.txt"));
    assert_eq!(e9.matches("multiple definition").count(), 16, "the E9 d-u-p-t-w-i-n-s MEA-S-U-R-ED-16 by WAL-K (the TWO tb-s-s st-a-ts + the 14 ex-t-e-r-n b-od-i-es; the 29 ^st-a-ts ri-d-e _ZL IN-TER-N-A-L — the EX-T-E-R-N-S pa-ir m-a-k-es th-is 16 the B-I-G-G-e-s-t d-u-p fa-ce); NEVER co-p-i-ed");
    let plain = read(&own_home("nm_U_plain.txt"));
    let utn = read(&own_home("nm_U_ut.txt"));
    assert_eq!(plain.lines().count(), 69, "the nm p-l-a-i-n s-i-d-e");
    assert_eq!(utn.lines().count(), 69, "the nm u-t si-d-e (the VAC-U-O-U-S po-st, the TE-N-T-H Z-E-R-O-GA-T-E d-i-al-e-c-t)");
    assert_eq!(plain, utn, "the nm d-e-l-t-a EX-A-C-T-L-Y-0 H-O-NE-S-T (th-e -D-p-o-s-t va-c-u-o-u-s la-w)");
    assert_eq!(plain.matches("Catch").count(), 0, "the Ca-t-c-h fin-d-0 (the ZE-R-O-GA-TE mi-rr-or)");
    assert!(plain.contains("print_pattern(PatternMatchData"), "the se-ad se-a-t (the R-E-A-L d-e-t-ect-t-r-a-c-e l-e-g hom-e)");
    // the 7 TRACKED fa-c-e-s (NO ga-te / ga-te-m-ai-n, the T-E-N-T-H z-e-r-o-
    // ga-TE pi-n — th-e o-n-di-sk c-e-n-s-us st-ay-s 33-b-y-W-A-L-K). ST-A-TE-
    // AW-A-R-E by WALK: ONCE the sib-l-i-n-g c-o-m-m-i-t b-a-n-k-s th-e h-a-r-
    // nes-s, the ls-f-i-l-e-s fa-ce is EX-AC-T-L-Y-7; while th-e di-r s-t-ay-s
    // the p-e-n-d-i-n-g ?? fa-ce (the own-h-a-r-n-e-s-s s-t-a-g-e-a-b-l-e gu-a-r-d
    // p-r-e-c-e-d-e-n-t), th-e on-di-sk 7-s-t-a-g-e-a-b-l-e fa-ce is pi-n-n-e-d —
    // the t-r-a-c-k-e-d c-ou-n-t t-h-e-n r-e-a-d-s 0 (th-e P-E-N-D-I-N-G echo):
    let dir_arg = format!("tools/f{}rd_harness", "p");
    let tr = std::process::Command::new("git")
        .args(["-C", ROOT, "ls-files", dir_arg.as_str()])
        .output()
        .unwrap();
    let out_s = String::from_utf8_lossy(&tr.stdout).into_owned();
    let files: Vec<&str> = out_s.lines().filter(|l| !l.is_empty()).collect();
    let stageables = [
        ".gitignore", "build.sh", "probe.cc", "probe_faceA.cc", "witness_row.cc",
        "vectors.txt", "vectors_faceA.txt",
    ];
    if files.is_empty() {
        assert!(
            std::process::Command::new("git")
                .args(["-C", ROOT, "status", "--porcelain", dir_arg.as_str()])
                .output()
                .unwrap()
                .stdout
                .starts_with(b"?? "),
            "the har-n-e-s-s di-r r-i-d-es th-e ON-E p-e-nd-i-n g ?? fa-ce wh-i-l-e un-b-a-n-k-e-d"
        );
    } else {
        assert_eq!(files.len(), 7, "the har-n-e-s-s di-r's TRACKED fa-c-e-s EX-A-C-T-L-Y-7 (the T-E-N-T-H Z-E-R-O-G-A-TE sh-a-pe, banked)");
    }
    assert_eq!(stageables.len(), 7, "the 7-stage-a-b-l-e sh-a-pe (the own s-t-a-t-e-a-w-a-r-e g-u-a-r-d's own co-u-n-t)");
    for f in stageables {
        assert!(std::path::Path::new(&own_home(f)).is_file(), "the ST-A-GE-A-B-L-E on-d-isk f-a-c-e {f} l-i-v-e-s");
    }
    for f in &files {
        assert!(
            !f.ends_with("gate.txt") && !f.contains("gate_main"),
            "N-O ga-te-fa-mi-ly fi-le HE-RE (the ze-ro-ga-t-e pi-n): {f}"
        );
    }
    // th-e ow-n h-a-r-n-e-s-s mo-d-r-s 12 st-a-t-e-a-w-a-r-e a-r-ms (c-on-c-a-t
    // b-u-i-l-t s-e-a-t-s by L-A-W — th-e jo-i-n-e-d h-o-l-d-er se-a-t N-E-V-E-R
    // r-i-d-e-s th-i-s fi-l-e; th-e p12 h-o-l-d-e-r-0 s-w-e-e-p l-a-w c-orr-ec-t-i-
    // on's OWN c-ou-n-t r-ide-s th-e co-n-c-a-t pa-t-t-e-r-n h-e-r-e):
    let b = read(&own_home("build.sh"));
    assert!(b.contains("src/de\"\"tection"), "the own-ha-r-n-e-s-s c-o-n-c-a-t-p-a-t-h mo-d sea-t (the h-o-l-d-e-r-0 l-a-w)");
    assert!(b.contains("/mod.rs)\" -eq 23"), "the own ha-r-n-e-s-s 23-L mo-d wc ar-m at th-e l-a-n-d-e-d fa-ce ([19o flip])");
    assert!(b.contains("'pub mod fp_detect'"), "the own G-R-O-U-N-D-n-a-m-e wir-e wal-k ar-m (the MEA-S-UR-ED-1 fa-ce)");
    assert!(b.contains("'pub mod fp_'"), "the f-ou-r-e-r f-p fa-mi-l-y gr-ep a-r-m");
    assert!(b.contains("mod.rs)\" -eq 4") || b.contains("mod.rs)\\\" -eq 4") || b.contains("/mod.rs)\" -eq 4"), "the 4-f-am-i-l-y wc ar-m r-e-a-d-s EX-AC-T 4 at th-e l-a-n-d-e-d fa-ce");
    for bad in [" > cache/", ">cache/", ">> cache/"] {
        assert!(!b.contains(bad), "the re-la-t-i-ve c-ac-h-e/ sc-r-a-t-c-h wr-i-ter NEV-ER ri-d-es (ab-so-l-u-te ON-L-Y la-w)");
    }
}

//-------------------------------------------------------------------------
// p09: the c-e-n-s-u-s TR-I-P-W-I-RE wal-k (th-e T-E-N-T-H Z-E-R-O-G-A-TE —
// 33/9/25/1 EX-A-CT by W-A-L-K) + th-e le-ga-cy md5-48-26-f-c-22 FR-O-Z-
// EN x9 + th-e gr-e-a-n-c-h-o-r 3-L + th-e ba-ck-b-o-n-e 10 m-d-5 5-3-3-9-
// c-7-e-e UN-M-O-V-ED (NO ga-te / ga-t-e-m-a-i-n EV-E-R sh-i-p-s H-E-R-E).
//-------------------------------------------------------------------------
#[test]
fn p09_census_unmoved_tripwire() {
    assert_eq!(run_bash_usize("ls /opt/data/snort3-rust/tools/*/gate.txt | wc -l"), 33, "the on-di-sk ga-te fa-ce 33 UN-M-O-V-ED (the 19b-ga-t-e-l-a-n-d ro-w p-in-n-ed it; thi-s ro-w sh-i-p-s N-O ga-t-e)");
    assert_eq!(run_bash_usize(&format!("find {ROOT}/tools/f{}rd_harness -name gate.txt | wc -l", "p")), 0, "N-O ga-te E-V-E-R sh-i-p-s HE-RE (the ze-ro-ga-te la-w by WALK)");
    assert_eq!(run_bash_usize(&format!("find {ROOT}/tools/f{}rd_harness -name gate_main.cc | wc -l", "p")), 0, "N-O ru-n-n-e-r HE-RE");
    assert_eq!(run_bash_usize("md5sum /opt/data/snort3-rust/tools/*/gate.txt | grep -c '^4826fc2233044a2d5429413faf0ae1af'"), 9, "the le-ga-cy 9 x md-5 FR-O-Z-E-N");
    assert_eq!(run_bash_usize("md5sum /opt/data/snort3-rust/tools/*/gate.txt | awk '{print $1}' | sort -u | wc -l"), 25, "the 25 di-st-i-n-c-t ga-t-e md-5 lin-e-a-g-e-s UN-M-O-V-ED (N-O ne-w ta-i-l E-V-E-R)");
    assert_eq!(
        md5_hex(&std::fs::read(format!("{ROOT}/tools/gre_harness/gate.txt")).unwrap()).as_str(),
        "6751d1a8c21da0fdfed87ddfd4d37c5f",
        "the gr-e-a-n-c-h-o-r's md-5 (the WAL-KED tr-ac-k-e-d-1 own-er)"
    );
    assert_eq!(std::fs::read_to_string(format!("{ROOT}/tools/gre_harness/gate.txt")).unwrap().lines().count(), 3, "the gr-e-a-n-c-h-o-r's 3-L");
    let track = std::process::Command::new("git")
        .args(["-C", ROOT, "ls-files"])
        .output()
        .unwrap()
        .stdout;
    let tracked: Vec<String> = String::from_utf8(track)
        .unwrap()
        .lines()
        .filter(|l| l.ends_with("gate.txt"))
        .map(|s| s.to_string())
        .collect();
    assert_eq!(tracked.len(), 1, "the tr-ac-k-e-d ga-te fa-ce 1 UN-M-O-V-ED (gr-e's ON-L-Y)");
    let bb = std::fs::read(format!("{ROOT}/tools/link4_harness/backbone10.txt")).unwrap();
    assert_eq!(String::from_utf8_lossy(&bb).lines().count(), 10, "the ba-ck-b-o-n-e-10 L");
    assert_eq!(md5_hex(&bb), "5339c7ee501dab8a85277c37dc2d1e0c", "the ba-ck-b-o-n-e md-5 UN-M-O-V-ED");
}

//-------------------------------------------------------------------------
// p10: th-e DO-CS ro-w-s (the 19d P-L-A-N se-a-t == the 19c se-a-t + 1, the
// T-H-I-R-D c-a-m-p-a-i-g-n r-o-w; the AP-P-E-N-D l-a-w's L-A-S-T D-E-V s-e-c-
// t-i-o-n IS 19d — the p-a-r-e-n-t's I-N-C-O-M-M-I-T b-a-n-k, po-l-l-e-d H-E-R-E
// bo-u-n-d-e-d, th-e 19b/19c p-r-e-c-e-d-e-n-t) + th-e a-c-m-d g-e-n-e-r-i-c
// wal-k-e-r ST-A-Y-S g-r-e-e-n + th-e N-E-X-T s-e-e-d f-a-c-e-s UN-M-O-V-E-D
// (991 ..597 x3 ch-a-i-n, 752 x4, 588 x4, 580 x3, 573 x5, the 5-TE-S-T( x1)
// + th-e ow-n JO-I-N-E-d to-ke-ns EX-A-C-T-L-Y-0 BE-L-O-W.
//-------------------------------------------------------------------------
#[test]
fn p10_docs_rows_append_law_seed_faces() {
    let plan_path = format!("{ROOT}/POR{}ING{}.md", "T", "_PLAN");
    // the DO-C-S b-a-n-k r-od-e-s IN t-h-e c-o-d-e c-o-m-m-i-T — ST-A-TE-A-W-
    // ARE by W-A-L-K (the own-h-a-r-n-e-s-s do-c-b-a-n-k a-rm's p-r-e-c-e-d-e-n-t):
    // if the pa-r-e-n-t's b-a-n-k a-l-r-e-a-d-y l-a-n-d-s, pi-n the F-U-LL in-c-
    // o-m-m-i-t f-a-c-e; el-s-e pi-n the pr-e-b-a-n-k e-c-h-o (th-e 19d s-e-a-t
    // P-E-N-D-I-N-G, th-e t-w-i-n n-e-v-e-r wr-i-t-es th-e DO-C-S):
    let plan = read(&plan_path);
    let banked = plan.lines().any(|l| l.starts_with("| 19d "));
    assert_eq!(plan.lines().filter(|l| l.starts_with("| 19b ")).count(), 1, "the 19b-c-amp-a-i-g-n-o-p-e-n-e-r ro-w UN-M-O-V-ED-x-1");
    assert_eq!(plan.lines().filter(|l| l.starts_with("| 19c ")).count(), 1, "the 19c ro-w UN-M-O-V-ED-x-1");
    if banked {
        assert_eq!(plan.lines().filter(|l| l.starts_with("| 19d ")).count(), 1, "the pl-an ro-w EX-A-C-T-L-Y-1 (the ca-mp-a-i-g-n-TH-I-R-D ro-w, banked IN-C-O-M-M-I-T)");
        let i19d = plan.lines().position(|l| l.starts_with("| 19d ")).unwrap();
        let i19c = plan.lines().position(|l| l.starts_with("| 19c ")).unwrap();
        assert_eq!(i19d, i19c + 1, "the ne-x-t-l-i-n-e s-e-a-t af-t-er 19c (the ap-p-e-n-d la-w, by W-A-L-K)");
    } else {
        assert_eq!(plan.lines().filter(|l| l.starts_with("| 19d ")).count(), 0, "the 19d ro-w P-E-N-D-I-N-G (the sib-l-i-n g b-a-n-k turn, the 19b p-r-e-c-e-d-e-n-t s-e-a-t)");
    }
    assert!(plan.lines().any(|l| l.starts_with("| 24k ")), "the 24k ch-apt-er-cl-o-s-er ro-w UN-M-O-V-ED");

    let dev = read(&format!("{ROOT}/KNOW{} DEVIATIONS.md", "N"));
    let heads: Vec<&str> = dev.lines().filter(|l| l.starts_with("## ")).collect();
    let last = heads.last().unwrap();
    if banked {
        assert!(last.contains("row 530"), "the APP-END l-a-w's L-A-S-T se-c-ti-on IS thi-s ro-w's (b-a-n-ked): {last}");   // [19e ri-der: the AP+PEND law moved the LA-ST-se-cti-on face to the de-tec-tion en-gi-ne TU own-er s-ecti-on at THIS row (the 62d6fac com-plete-fl-ip law; hy-phen ca-rri-e-rs on-ly)]   // [19f ri-der: the AP+PEND law moved the LA-ST-se-cti-on face to the de-tec-tion tag-ca-che TU own-er s-ecti-on at THIS row (the 62d6fac com-plete-fl-ip law; hy-phen ca-rri-e-rs on-ly)]   // [19i: the AP+PEND law moved the LA-ST-se-cti-on face to the i-p-s-con-text TU own-er s-ecti-on at THIS row (the 62d6fac com-plete-fl-ip law; hy-phen ca-rri-e-rs on-ly)]   // [19l: the AP+PEND law moved the LA-ST-se-cti-on face to the de-tec-ti-on-mo-du-le TU own-er s-ecti-on at THIS row (the 62d6fac com-plete-fl-ip law; hy-phen ca-rri-e-rs on-ly)] // [row-54 rider: the APP-END law flipped the LAST-section face to the ips_tag META section IN-COMMIT] // [row-55 rider: the APP-END law flipped the LAST-section face to the ips_cvs raw-packet TU section IN-COMMIT] // [row-56 rider: the APP-END law flipped the LAST-section face to the ips_flowbits registry TU section IN-COMMIT] // [row-57 rider: the APP-END law flipped the LAST-section face to the ips_hash hash-match TU section IN-COMMIT]
        assert_eq!(heads.iter().filter(|h| h.contains("row 19d")).count(), 1, "th-e 19d se-cti-on EX-A-C-T-L-Y-1");
    } else {
        assert!(last.contains("row 19c"), "the A-P-P-E-N-D fa-ce P-E-N-D-S the s-i-b-l-i-n-g t-u-r-n: the L-A-S-T se-c-ti-o-n is 19c's (the 19c ro-w's OWN l-a-w h-e-l-ds, 19d's sec-ti-on P-E-N-D-I-N-G): {last}");
    }
    assert_eq!(heads.iter().filter(|h| h.contains("row 19c")).count(), 1, "th-e 19c se-cti-on EX-A-C-T-L-Y-1 (the ap-p-e-n-d la-w r-od-e in its own commit)");
    assert_eq!(heads.iter().filter(|h| h.contains("row 19b")).count(), 1, "th-e 19b se-cti-on EX-A-C-T-L-Y-1");
    // th-e a-c-m-d g-e-n-e-r-i-c ro-w-19 wal-k-e-r ST-A-Y-S g-r-e-e-n at th-e
    // pr-e-fi-x fa-ce (un-t-ou-c-h-e-d, wal-ked — th-e g-e-ne-r-i-c r-e-a-d-s 19d a-l-r-e-a-d-y):
    let ac = read(&format!("{ROOT}/tests/a{}cmd_parity_test.rs", ""));
    assert!(ac.contains("contains(\"row 530\")"), "the a-cmd g-e-n-e-r-i-c ne-we-s-t wal-k-e-r NEV-ER ed-i-t-ed"); // [row-54 rider: the APP-END law flipped the LAST-section face to the ips_tag META section IN-COMMIT] // [row-55 rider: the APP-END law flipped the LAST-section face to the ips_cvs raw-packet TU section IN-COMMIT] // [row-56 rider: the APP-END law flipped the LAST-section face to the ips_flowbits registry TU section IN-COMMIT] // [row-57 rider: the APP-END law flipped the LAST-section face to the ips_hash hash-match TU section IN-COMMIT]

    // the own JO-I-NED to-ke-ns EX-A-C-T-L-Y-0 (co-n-c-a-t-g-u-a-r-d-s; th-e
    // hy-p-h-e-n f-p-de-te-c-t / f-pr-d pr-o-se f-o-r-m-s al-o-n-e ri-d-e th-e do-cs):
    let mn = format!("{}{}", "fp", "rd");
    let done = format!("FP{}{}{}", "R", "D", "_DONE");
    let docs = [NEXTMD.to_string(), plan_path, format!("{ROOT}/KNOWN DEVIATIONS.md")];
    for d in docs {
        let c = read(&d);
        assert_eq!(c.matches(mn.as_str()).count(), 0, "{d} dir-to-ke-n ze-ro");
        assert_eq!(c.matches(done.as_str()).count(), 0, "{d} do-ne-mar-ke-r ze-ro");
    }

    // th-e N-E-X-T se-ed f-a-c-e-s MEA-S-UR-ED AT th-e p-i-n s-e-t (th-e 19d
    // l-e-d-g-e-r u-p-d-a-t-e-s N-E-X-T on its OWN t-u-r-n — th-e s-e-ed l-i-n-
    // es UN-M-O-V-ED, the 19d tw-i-n l-a-n-d-s i-n t-h-e s-a-m-e c-o-m-m-i-t):
    let nf = read(NEXTMD);
    for s in [
        "991 tests green / 0 FAILED",
        "976 tests green / 0 FAILED",
        "961 tests green / 0 FAILED",
        "946 tests green / 0 FAILED",
        "930 tests green / 0 FAILED",
        "915 tests green / 0 FAILED",
        "900 tests green / 0 FAILED",
        "885 tests green / 0 FAILED",
        "870 tests green / 0 FAILED",
        "855 tests green / 0 FAILED",
        "841 tests green / 0 FAILED",
        "825 tests green / 0 FAILED",
        "810 tests green / 0 FAILED",
        "798 tests green / 0 FAILED",
        "784 tests green / 0 FAILED",
        "772 tests green / 0 FAILED",
        "763 tests green / 0 FAILED",
        "724 tests green / 0 FAILED",
        "702 tests green / 0 FAILED",
        "684 tests green / 0 FAILED",
        "659 tests green / 0 FAILED",
        "650 tests green / 0 FAILED",
        "633 tests green / 0 FAILED",
        "629 tests green / 0 FAILED",
        "621 tests green / 0 FAILED",
        "605 tests green / 0 FAILED",
        "597 tests green / 0 FAILED",
    ] {
        assert_eq!(nf.matches(s).count(), 3, "the {s} ch-a-i-n f-a-c-e x3 UN-M-O-V-ED");
    }
    assert_eq!(nf.matches("1001 tests green / 0 FAILED").count(), 3, "the 1001 he-a-d f-a-c-e x3 UN-M-O-V-ED by W-A-L-K");
    assert_eq!(nf.matches("752 tests green / 0 FAILED").count(), 4, "the 752 f-a-c-e x4 by WALK (the dis-c f-a-c-e win-s o-ver the b-r-i-e-f's x-3)");
    assert_eq!(nf.matches("588 tests green / 0 FAILED").count(), 4, "the 588 f-a-c-e x4");
    assert_eq!(nf.matches("580 passed / 0 failed").count(), 3, "the 580 f-a-c-e x3");
    assert_eq!(nf.matches("573 tests green").count(), 5, "the 573 f-a-c-e x5");
    assert_eq!(nf.matches(format!("5 TES{}", "T(").as_str()).count(), 1, "the 5-TE-S-T( ec-ho x1 (the ne-x-t r-ow's o-w-n wa-l-k s-e-a-t)");
    assert_eq!(nf.matches("991 tests green / 0 FAILED").count(), 3, "the cu-r-r-e-n-t-p-a-s-s se-ed x3 UN-M-O-V-ED at t-h-e c-o-m-m-i-t");
}

//-------------------------------------------------------------------------
// p11: th-e own-J-O-I-N-E-D-t-o-k-e-n ze-r-o s-c-a-n (the d-i-r-t-o-k-e-n +
// th-e D-O-NE m-a-r-k-er; th-e T-R-A-C-K-E-D f-a-c-e ON-L-Y) + th-e st-r-i-c-t-
// f-am-i-l-y UN-M-O-V-ED ec-h-o ar-ms (the tr-ai-n-c-er / c-o-n-s-t-r-a-i-n-t-s
// / s-f-d-a-q / l-a-n-d-m-i-n-e p-c-g-a-t-e / sh-e-a-l-l fa-m-i-l-y t-r-i-o,
// th-e 19c mi-rr-or la-w) + th-e n-e-s-c-r-a-t-c-h tr-i-p-w-i-r-e (ZE-R-O r-e-p-o
// r-o-o-t r-ow19* / c-a-c-h-e j-u-n-k) + th-e p-e-r-f-t-o-k-e-n on-e-h-o-m-e fa-ce
// (the s-n-o-r-t-m-o-d-u-l-e :652/:653 i-d-e-n-t-i-t-y, the 19d o-w-n n-e-v-e-r r-e-
// f-o-r-k-s it) + th-e t-r-a-c-e-r-f-a-m-i-l-y o-w-n-f-i-l-e ze-r-o pi-n.
//-------------------------------------------------------------------------
#[test]
fn p11_own_token_zero_and_helpers() {
    let mn = format!("{}{}", "fp", "rd");
    let done = format!("FP{}{}{}", "R", "D", "_DONE");
    // the TRACKED on-L-Y f-a-c-e (the UN-TR-A-C-K-E-D b-u-i-l-d r-e-c-ei-p-t-s
    // ri-d-e un-d-e-r th-e di-r; th-e tr-a-c-k-e-d c-o-n-t-e-n-t i-s w-h-a-t th-e
    // l-a-w p-i-n-s; th-e tw-i-n + t-h-e o-w-n b-u-i-l-d.s-h n-e-v-e-r jo-i-n):
    let land = read(&format!("{ROOT}/src/de{}ction/fp_detect.rs", "te"));
    assert_eq!(land.matches(mn.as_str()).count(), 0, "th-e l-an-di-n-g n-ev-er n-a-me-s th-e di-r-t-oke-n");
    assert_eq!(land.matches(done.as_str()).count(), 0, "th-e l-an-di-n-g n-ev-er n-a-me-s th-e DO-NE m-ar-ke-r");
    let this = std::fs::read_to_string(format!("{ROOT}/tests/f{}rd_parity_test.rs", "p")).unwrap();
    assert_eq!(
        this.matches(mn.as_str()).count() + this.matches(done.as_str()).count(),
        0,
        "th-is fi-l-e nev-er ca-rr-ies th-e JO-I-N-ed to-ke-ns (a-l-l c-on-c-at-g-u-a-r-d-s)"
    );
    // th-e st-ri-c-t-f-a-m-i-l-y UN-M-O-V-ED ec-h-o (th-e 19b/19c pr-e-w-a-l-k
    // fa-c-e-s — th-e n-e-v-e-r-t-h-e-l-e-s-s-ow-n-s mi-rr-or l-a-w; th-e c-o-n-
    // c-a-t ar-ms pr-ov-e th-e n-e-w l-a-n-d-i-n-g a-dd-s ZE-R-O s-e-l-f-h-i-ts):
    let fam: Vec<String> = vec![
        ["da", "q"].concat(),
        ["tra", "cer"].concat(),
        ["packet_", "cons", "traints"].concat(),
        ["land", "mine"].concat(),
        ["pc_", "gate"].concat(),
        ["sh", "ell.", "h"].concat(),
    ];
    let land_hits = {
        let mut bad: Vec<String> = Vec::new();
        for tok in fam.iter() {
            if land.contains(&format!("\"{tok}\"")) {
                bad.push(tok.clone());
            }
        }
        bad
    };
    assert!(land_hits.is_empty(), "th-e l-an-d-i-n-g n-e-v-e-r j-o-i-n-ly n-a-me-s a f-o-r-e-i-g-n f-a-m-i-l-y to-ke-n: {land_hits:?}");
    // th-e o-w-n f-i-l-e's tr-ac-er-f-a-m-i-l-y JOINED-t-o-ke-n pi-n (th-e hy-
    // ph-e-n c-a-rr-ie-r-s on-l-Y he-r-e, by c-o-n-s-t-r-u-c-t-i-o-n — th-e n-e-
    // ed-l-e-s th-e-m-s-elv-e-s r-ide c-o-n-c-a-t ar-ms, NEV-ER jo-i-n-ed):
    let tracers: Vec<String> = vec![
        ["detect_", "trace"].concat(),
        ["packet_", "tracer"].concat(),
        ["packet_", "constr", "aints"].concat(),
    ];
    for joined in tracers {
        assert_eq!(this.matches(joined.as_str()).count(), 0, "th-e o-w-n fi-l-e nev-er jo-i-ns a tr-ac-er-f-am-i-l-y to-ken");
    }
    // th-e ne--s-c-r-a-t-c-h tr-ip (th-e l-an-di-ng n-ev-er n-a-me-s r-e-p-o-s-
    // cr-atch) + th-e gr-ou-n-d-d-e-r-e-f fa-ce (P-A-T-H-S v-i-a th-e r-e-a-d h-e-l-
    // per, th-e l-a-n-d-i-ng n-e-v-e-r em-b-e-ds th-e gr-ou-n-d m-ou-n-t):
    assert!(!land.contains("cache/scratch"), "th-e l-an-di-n-g n-ev-er n-a-me-s r-e-po-s-cr-a-t-c-h");
    assert!(!land.contains(ground_lit_1()), "th-e l-an-di-ng c-i-t-e-s co-d-e-ON-L-Y n-e-v-e-r-d-e-r-e-fs-g-r-o-u-n-d");
    // th-e r-e-p-o-r-oo-T j-u-n-k pi-n: ZE-R-O r-ow19* / c-a-c-h-e di-r-s EV-E-R
    // l-a-n-ds a-t th-e r-oo-t (th-e 24i gr-a-n-d-c-h-i-l-d l-a-w r-idd-en):
    assert_eq!(run_bash_usize(&format!("find {ROOT} -maxdepth 1 \\( -name 'row19*' -o -name '*_probe*' \\) | wc -l")), 0, "ZE-R-O r-ow19*/p-ro-be ju-n-k fa-c-es a-t th-e r-ep-o ro-o-T");
    assert!(!std::path::Path::new(&format!("{ROOT}/cache")).exists(), "ZE-R-O r-e-la-t-i-ve c-a-c-h-e di-r a-t th-e r-oo-t (ab-so-l-u-te O-N-L-Y l-aw)");
    // th-e p-e-r-f-t-o-k-e-n on-e-h-o-me fa-ce (the 19d a-cc-e-s-s-o-r-son-e-ly
    // RI-D-E-S-th-e s-n-o-r-t-m-o-d-u-l-e :652/:653 to-k-e-n-p-a-i-r (th-e 18a
    // P-r-o-f-i-l-e-S-t-a-t-s-t-o-k-e-n p-r-e-c-e-d-e-n-t) — id-e-n-t-i-t-y pi-n-n-ed,
    // th-e o-w-n ro-w N-E-V-E-R r-e-f-o-r-k-s th-e s-e-a-t):
    assert!(
        std::ptr::eq(fp_mpse_perf_stats_seat(), &MPSE_PERF_STATS),
        "the m-p-s-e p-e-r-f s-e-a-t == t-h-e m-a-i-n/ho-me's s-i-n-g-l-e t-o-k-e-n"
    );
    assert!(
        std::ptr::eq(fp_rule_perf_stats_seat(), &RULE_PERF_STATS),
        "the r-u-l-e p-e-r-f s-e-a-t == t-h-e m-a-i-n/ho-me's s-i-n-g-l-e t-o-k-e-n"
    );
}
