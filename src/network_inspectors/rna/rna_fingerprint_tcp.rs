//! Flat, cite-heavy literal port of the `rna_fingerprint_tcp` DATA FACE (C52).
//!
//! GROUND (verified md5 + line counts before writing, 2026-12-25):
//!   network_inspectors/rna/rna_fingerprint_tcp.h  142 L  md5 e5df91ac9a9f240fedaf10d797856593
//!   network_inspectors/rna/rna_fingerprint_tcp.cc 1022 L  md5 7f3bda8d87c4793a24cad98e5303bfbd
//!
//! LANDED FACES (the data face; the table/packet legs DOCUMENT-DEFER below):
//! * [`parse_fp_element`] — cc:48-56: `istringstream in(data); while (in >>
//!   tok) fpe.emplace_back(tok); return 1;` — whitespace-split + the ported
//!   `FpElement(const std::string&)` ctor (rna_fingerprint.cc:36-40 ->
//!   `FpElement::from_str`, rna_fingerprint.rs:95). MEASURED: the ground
//!   stream-extraction loop splits on the C ws set; `str::split_whitespace`
//!   covers the same set (space, \t, \n, \r, \f, \v) — the C49 fold
//!   (rna_fingerprint_udp.rs:180-184). The ground's `return 1` carry is
//!   unused at every call site (cc:78-82 discards it); the port returns ().
//! * [`TcpFingerprint`] — h:40-66: default ctor + the RawFingerprint ctor
//!   (cc:71-84), `operator==` (cc:86-98), `clear()` (h:54-63).
//! * [`FpTcpKey`] — h:68-86, the raw-pointer key struct, folded to a
//!   borrowed slice (see the syn_tcpopts-FOLD note).
//! * [`TcpFpProcessor`] — h:88-124 over the private h:117
//!   `TcpFpContainer tcp_fps;`: `push` (cc:100-106), inline `get(fpid)`
//!   (h:104-108), inline `get_tcp_fps` (h:111-112).
//! * [`get_tcp_fp_processor`] / [`set_tcp_fp_processor`] — h:128-129 /
//!   cc:58-66 over the cc:44 THREAD_LOCAL seat.
//!
//! FLATTEN (the CITED-DEV decision, C48/C49 precedent):
//!   ground h:40 `class SO_PUBLIC TcpFingerprint : public FpFingerprint`.
//!   The base (rna_fingerprint.h:40-79) was NOT ported at this face's
//!   landing (CITED-DEV) — C55 has since ported it (rna_fingerprint.rs
//!   `FpFingerprint` + `FpType`); the flatten stays as-is (the face's
//!   choice, the face's unit). Unlike the C49 DhcpFingerprint flatten (which
//!   dropped `ttl` because the subclass never touched it), THIS subclass
//!   touches ALL FOUR base fields: the ctor copies them (cc:73-76
//!   `fpid/fp_type/fpuuid/ttl`), `operator==` compares them (cc:89-92), and
//!   `clear()` resets them via `FpFingerprint::clear()` (h:56 ->
//!   rna_fingerprint.h:72-77: `fpid=0; fp_type=0; fpuuid.clear(); ttl=0;`).
//!   So all four ride as CITED-DEV flattened fields on the struct. The base
//!   `clear()` is virtual with no other state (MEASURED: rna_fingerprint.h
//!   :72-77 body touches only the four fields), so the flatten is exact.
//!
//! operator==-EQ-FOLD (the MEASURED ground quirk — REFUTED nothing,
//! CONFIRMED the child-measured ws exclusion):
//!   cc:86-98 compares fpid, fp_type, fpuuid, ttl, then std::equal over
//!   tcp_window, mss, id, topts (FOUR legs), then df. **`ws` is NEVER
//!   compared** — there is no ws leg at cc:86-98 (MEASURED: the only `ws`
//!   references in the whole .cc are the ctor copy cc:82, the h:51 field
//!   decl, the h:61 clear, and the table build cc:119+ which reads
//!   tcp_window, not ws). Two fingerprints differing ONLY in `ws` are `==`
//!   in the ground; the port mirrors this EXACTLY (hand-impl PartialEq over
//!   the 9 compared fields, ws excluded).
//!
//! std::equal-FOLD (the load-bearing length law — MEASURED, do NOT invent
//!   length checks the ground lacks):
//!   `std::equal(first1, last1, first2)` (the 3-arg overload) walks
//!   [first1, last1) and reads [first2, ...) pairwise WITHOUT a length
//!   argument — it NEVER compares the two container sizes. If the second
//!   range is SHORTER the read is UB; if LONGER the tail is ignored. The
//!   ground relies on same-structure inputs (fingerprints built from the
//!   same config grammar). The SAFE fold: iterate over `self`'s range
//!   (exactly what std::equal walks) and bounds-check the other side,
//!   returning false on overrun — the C49 match_dhcp_options fold
//!   (rna_fingerprint_udp.rs:195-207), where the ground's unbounded pointer
//!   walk became the port's bounds-checked leg. Element compare rides the
//!   ported `FpElement::operator==` (rna_fingerprint.rs:197-212 — the
//!   ground's type-switched compare, rna_fingerprint.cc:49-70). NO length
//!   equality check is invented: [a] vs [a,b] under std::equal is TRUE in
//!   the ground (the extra `b` is never read) and TRUE here; [a] vs [] is
//!   UB in the ground and false here (the one documented safe divergence,
//!   unreachable for same-structure inputs).
//!
//! syn_tcpopts-FOLD (the C49 FpDHCPKey precedent, rna_fingerprint_udp.rs
//!   :209-224):
//!   ground h:71-72 carries the raw pair `uint8_t* syn_tcpopts;
//!   int num_syn_tcpopts;`. The port folds the pair into ONE
//!   `Option<&'a [u8]>`: `None` == the ground's null pointer, the length
//!   rides inside the reference (`slice.len()` == num_syn_tcpopts). No raw
//!   pointer, no unsafe, no UB surface invented. The other 12 fields ride
//!   1:1 (int -> i32, uint8_t* -> folded slice, bool -> bool). The ground
//!   struct has NO ctor/NSDMI (all fields uninitialized at declaration —
//!   the cc:404 caller zero-inits via `FpTcpKey fpk{}`), so the port gives
//!   every field its C zero default (`Default` derive: 0/false/None).
//!
//! CONTAINER (C48 precedent):
//!   ground h:92 `typedef std::unordered_map<uint32_t, TcpFingerprint>
//!   TcpFpContainer;` keyed by fpid. The port rides `HashMap<u32,
//!   TcpFingerprint>` (C48 SmbFpProcessor rna_fingerprint_smb.rs:223 used
//!   HashMap for the dedup container; NO deterministic-order requirement
//!   exists in the data face — iteration order only matters in the
//!   DOCUMENT-DEFERRED make_tcp_fp_tables, cc:108-239, which the port does
//!   not land).
//!
//! push keeps-first law (C48 precedent, rna_fingerprint_smb.rs:234-254):
//!   cc:102 `tcp_fps.emplace(tfp.fpid, tfp)` — std::unordered_map::emplace
//!   does NOT displace the stored element on a duplicate key (the
//!   first-inserted entry stays); `HashMap::insert` WOULD replace it, so
//!   the entry API is used to keep that law. cc:103-104: on a dup key,
//!   `WarningMessage("TcpFpProcessor: ignoring previously seen fingerprint
//!   id: %d\n", tfp.fpid)` — routed through the SAME framework
//!   reload_survivor_subscriptions::warning_message bridge (:803; the C48
//!   rna_fingerprint_smb.rs:247-251 + C50/C51 precedents). %d maps to the
//!   cfmt integer arm `Arg::I` (utils/cfmt.rs:28 — MEASURED: the enum has
//!   S/I/U/F; %d reads the int slot via got_int, cfmt.rs:33-39/61); fpid
//!   (u32) widens to i64 exactly as the C `int` promotion does for the
//!   printable domain. cc:105 `return result.second;` — true == newly
//!   inserted, false == dup rejected.
//!
//! SEAT (C48/C49 precedent, rna_fingerprint_smb.rs:270-286 /
//!   rna_fingerprint_udp.rs:351-376):
//!   cc:44 `static THREAD_LOCAL TcpFpProcessor* tcp_fp_processor =
//!   nullptr;` — `THREAD_LOCAL` expands to `thread_local`
//!   (main/snort_types.h:70-71), so the ground seat is PER-THREAD. The
//!   thread-local pointer shape rides `thread_local! { Cell<*mut T> }` +
//!   get/set fns with the ground's raw-pointer signature (`*mut`; the seat
//!   holds the pointer, the caller borrows).
//!
//! DOCUMENT-DEFERRED LEGS (ground cites; NOT landed — the heavy table /
//!   packet legs):
//! * `make_tcp_fp_tables(TCP_FP_MODE)` — cc:108-239 (h:98): the
//!   table_tcp_server/client[table_size] window-range tables (h:121-123,
//!   `table_size = TCP_MAXWIN + 1`, protocols/tcp.h). Needs TCP_MAXWIN +
//!   the pointer-into-container table walk; deferred with the table leg.
//! * `get_tcp_fp(const FpTcpKey&, uint8_t, TCP_FP_MODE)` — cc:241-355
//!   (h:100) + the cc:358-401 static get_tcp_option helper: the key-match
//!   walk over the tables. Deferred (rides make_tcp_fp_tables' tables).
//! * `get(const Packet*, RNAFlow*)` — cc:403-453 (h:102): the packet-leg
//!   key builder + table lookup. Deferred (Packet/RNAFlow unported).
//! * `RNAFlow::init()` — cc:457-460 + the cc:46
//!   `unsigned RNAFlow::inspector_id = 0;` static: RNAFlow is unported
//!   (rna_flow.rs is an 11 L stub). Deferred.
//! * `struct FpFingerprintState` — h:131-140 + cc:462-485 `set(const
//!   Packet*)`: the per-packet TCP-option state (initial_mss/timestamp/
//!   numopts/tcpopts/timeout). Deferred (Packet unported).
//! * `enum TCP_FP_MODE { SERVER, CLIENT }` (h:94): rides ONLY the
//!   deferred legs (make_tcp_fp_tables/get_tcp_fp); not landed.
//! * The cc:488-1022 `#ifdef UNIT_TEST` catch2 block: not production —
//!   its expectations re-derive in tests/rna_fingerprint_tcp_parity_test.rs.

use std::collections::HashMap;

use crate::framework::reload_survivor_subscriptions::warning_message;
use crate::network_inspectors::rna::rna_fingerprint::FpElement;
use crate::network_inspectors::rna::rna_fingerprint::RawFingerprint;
use crate::utils::cfmt::Arg;

/// Ground cc:48-56 `static int parse_fp_element(const string& data,
/// vector<FpElement>& fpe)` — `istringstream in(data); string tok; while (in
/// >> tok) fpe.emplace_back(tok); return 1;`. Whitespace-split (C++ stream
/// extraction skips leading ws then splits on ws; `split_whitespace` is the
/// same fold for ASCII — the C49 parse_fp_element-FOLD note,
/// rna_fingerprint_udp.rs:180-184) + [`FpElement::from_str`] (the port of
/// the ground `FpElement(const std::string&)` ctor, rna_fingerprint.cc:36-40
/// -> rna_fingerprint.rs:95 — MEASURED to match: the ctor is
/// `type(INVALID)` then `parse_value(str)`). The ground's `return 1` carry
/// is discarded at every call site (cc:78-82); the port returns ().
/// Module-level `pub` for the twin per the C49 fold_u32/match_dhcp_options
/// testability precedent (rna_fingerprint_udp.rs:194).
pub fn parse_fp_element(data: &str, fpe: &mut Vec<FpElement>) {
    for tok in data.split_whitespace() {
        fpe.push(FpElement::from_str(tok));
    }
}

/// Ground `class SO_PUBLIC TcpFingerprint : public FpFingerprint` (h:40-66).
///
/// The four `FpFingerprint` base fields ride FLATTENED (CITED-DEV at
/// landing — see the module FLATTEN note; the base is now ported at
/// rna_fingerprint.rs `FpFingerprint`, C55):
/// the ctor (cc:73-76), operator== (cc:89-92) and clear (h:56 ->
/// rna_fingerprint.h:72-77) all touch them, unlike the C49 flatten which
/// dropped the untouched `ttl`. Then the five own vectors + df (h:47-52).
#[derive(Debug, Clone)]
pub struct TcpFingerprint {
    /// base rna_fingerprint.h:65 `uint32_t fpid = 0;` (ctor cc:73)
    pub fpid: u32,
    /// base rna_fingerprint.h:66 `uint32_t fp_type = 0;` (ctor cc:74)
    pub fp_type: u32,
    /// base rna_fingerprint.h:67 `std::string fpuuid;` -> "" (ctor cc:75)
    pub fpuuid: String,
    /// base rna_fingerprint.h:68 `uint8_t ttl = 0;` (ctor cc:76)
    pub ttl: u8,
    /// h:47 `std::vector<FpElement> tcp_window;` -> []
    pub tcp_window: Vec<FpElement>,
    /// h:48 `std::vector<FpElement> mss;` -> []
    pub mss: Vec<FpElement>,
    /// h:49 `std::vector<FpElement> id;` -> []
    pub id: Vec<FpElement>,
    /// h:50 `std::vector<FpElement> topts;` -> []
    pub topts: Vec<FpElement>,
    /// h:51 `std::vector<FpElement> ws;` -> [] — NOT compared by
    /// operator== (the MEASURED ground quirk, cc:86-98 has no ws leg)
    pub ws: Vec<FpElement>,
    /// h:52 `bool df = false;`
    pub df: bool,
}

impl Default for TcpFingerprint {
    /// Ground h:44 `TcpFingerprint() = default;` + the NSDMI defaults:
    /// base NSDMI rna_fingerprint.h:65-68 (fpid=0, fp_type=0, fpuuid="",
    /// ttl=0), h:47-51 (five empty vectors), h:52 (df=false).
    fn default() -> Self {
        Self {
            fpid: 0,
            fp_type: 0,
            fpuuid: String::new(),
            ttl: 0,
            tcp_window: Vec::new(),
            mss: Vec::new(),
            id: Vec::new(),
            topts: Vec::new(),
            ws: Vec::new(),
            df: false,
        }
    }
}

impl TcpFingerprint {
    /// Ground h:44 `TcpFingerprint() = default;`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Ground cc:71-84 `TcpFingerprint::TcpFingerprint(const
    /// RawFingerprint& rfp)` — copies the four flattened base fields
    /// (cc:73-76 `fpid/fp_type/fpuuid/ttl` from RawFingerprint,
    /// rna_fingerprint.rs:232 — all four fields EXIST), then
    /// parse_fp_element over the five string fields (cc:78-82) and the df
    /// copy (cc:83). Unlike the C49 DHCP ctor (cc:64-65 gates the parse on
    /// `!rfp.dhcp55.empty()`), THIS ctor calls parse_fp_element UNGATED on
    /// all five strings (cc:78-82) — an empty string simply yields an empty
    /// vector under the split fold; the ungated calls are mirrored verbatim.
    pub fn from_raw(rfp: &RawFingerprint) -> Self {
        let mut me = Self::new();
        me.fpid = rfp.fpid;
        me.fp_type = rfp.fp_type;
        me.fpuuid = rfp.fpuuid.clone();
        me.ttl = rfp.ttl;

        parse_fp_element(&rfp.tcp_window, &mut me.tcp_window);
        parse_fp_element(&rfp.mss, &mut me.mss);
        parse_fp_element(&rfp.id, &mut me.id);
        parse_fp_element(&rfp.topts, &mut me.topts);
        parse_fp_element(&rfp.ws, &mut me.ws);
        me.df = rfp.df;
        me
    }

    /// Ground h:54-63 `void clear() override` — `FpFingerprint::clear()`
    /// (h:56 -> rna_fingerprint.h:72-77: `fpid = 0; fp_type = 0;
    /// fpuuid.clear(); ttl = 0;` — MEASURED: the virtual base clear body
    /// touches ONLY the four base fields, no other state, so the flattened
    /// reset below is exact), then clears the five vectors (h:57-61) and
    /// resets df (h:62). The `override` keyword rides the virtual base
    /// (now ported: rna_fingerprint.rs `FpFingerprint::clear`, C55).
    pub fn clear(&mut self) {
        // FpFingerprint::clear() (h:56 -> rna_fingerprint.h:72-77)
        self.fpid = 0;
        self.fp_type = 0;
        self.fpuuid.clear();
        self.ttl = 0;
        // h:57-61
        self.tcp_window.clear();
        self.mss.clear();
        self.id.clear();
        self.topts.clear();
        self.ws.clear();
        // h:62
        self.df = false;
    }
}

/// Ground cc:86-98 `bool TcpFingerprint::operator==(const
/// TcpFingerprint& y) const` — hand-impl over the NINE compared fields
/// (MEASURED quirk, CONFIRMED: cc:89-97 compares fpid, fp_type, fpuuid,
/// ttl, then std::equal over tcp_window/mss/id/topts, then df — **`ws` has
/// NO leg**; see the module operator==-EQ-FOLD note). NOT derived: a
/// derived PartialEq would compare ALL fields structurally (including ws),
/// diverging from the ground — the same law that rides the ported
/// `FpElement::operator==` as a manual impl (rna_fingerprint.rs:62-64/197).
impl PartialEq for TcpFingerprint {
    fn eq(&self, y: &Self) -> bool {
        self.fpid == y.fpid
            && self.fp_type == y.fp_type
            && self.fpuuid == y.fpuuid
            && self.ttl == y.ttl
            && vecs_equal_std(self.tcp_window.as_slice(), y.tcp_window.as_slice())
            && vecs_equal_std(self.mss.as_slice(), y.mss.as_slice())
            && vecs_equal_std(self.id.as_slice(), y.id.as_slice())
            && vecs_equal_std(self.topts.as_slice(), y.topts.as_slice())
            && self.df == y.df
        // NO ws leg — the ground cc:86-98 never compares ws (the quirk).
    }
}

/// The std::equal(first1, last1, first2) fold (the module std::equal-FOLD
/// note): walks `a`'s range element-wise against `b` WITHOUT a length
/// argument — `a.len()` drives the walk, `b` is bounds-checked (overrun ->
/// false; the ground's short-second-range read is UB, the port returns
/// false — the C49 match_dhcp_options safe-divergence precedent,
/// rna_fingerprint_udp.rs:195-207). Element compare rides the ported
/// `FpElement::operator==` (rna_fingerprint.rs:197-212). NO length-equality
/// check is invented: the ground's std::equal never compares sizes.
fn vecs_equal_std(a: &[FpElement], b: &[FpElement]) -> bool {
    a.len() <= b.len() && a.iter().zip(b.iter()).all(|(x, y)| x == y)
}

/// Ground `struct FpTcpKey` (h:68-86) — the raw-pointer key, folded to a
/// borrowed slice (see the module syn_tcpopts-FOLD note; the C49
/// FpDHCPKey precedent, rna_fingerprint_udp.rs:209-224). Ground fields:
/// `int synmss; uint8_t *syn_tcpopts; int num_syn_tcpopts; int
/// syn_timestamp; int tcp_window; int mss; int ws; int mss_pos; int
/// ws_pos; int sackok_pos; int timestamp_pos; bool df; bool isIpv6;`.
#[derive(Debug, Clone, Copy, Default)]
pub struct FpTcpKey<'a> {
    /// h:70 `int synmss;`
    pub synmss: i32,
    /// h:71 `uint8_t *syn_tcpopts;` + h:72 `int num_syn_tcpopts;` — the
    /// pair folds to ONE slice; None == null pointer, len == count.
    pub syn_tcpopts: Option<&'a [u8]>,
    /// h:73 `int syn_timestamp;`
    pub syn_timestamp: i32,
    /// h:75 `int tcp_window;`
    pub tcp_window: i32,
    /// h:76 `int mss;`
    pub mss: i32,
    /// h:77 `int ws;`
    pub ws: i32,
    /// h:79 `int mss_pos;`
    pub mss_pos: i32,
    /// h:80 `int ws_pos;`
    pub ws_pos: i32,
    /// h:81 `int sackok_pos;`
    pub sackok_pos: i32,
    /// h:82 `int timestamp_pos;`
    pub timestamp_pos: i32,
    /// h:84 `bool df;`
    pub df: bool,
    /// h:85 `bool isIpv6;`
    pub is_ipv6: bool,
}

/// Ground `class SO_PUBLIC TcpFpProcessor` (h:88-124) over the private
/// h:117 `TcpFpContainer tcp_fps;` (the h:92 typedef:
/// `std::unordered_map<uint32_t, TcpFingerprint>`). The table members
/// (h:119-123) ride the DOCUMENT-DEFERRED make_tcp_fp_tables leg.
#[derive(Debug, Default)]
pub struct TcpFpProcessor {
    /// h:117 `TcpFpContainer tcp_fps;` — HashMap per the CONTAINER note
    /// (C48 SmbFpProcessor precedent, rna_fingerprint_smb.rs:223).
    tcp_fps: HashMap<u32, TcpFingerprint>,
}

impl TcpFpProcessor {
    /// Ground cc:100-106 `bool TcpFpProcessor::push(const
    /// TcpFingerprint& tfp)` — `const auto& result =
    /// tcp_fps.emplace(tfp.fpid, tfp); if (!result.second)
    /// WarningMessage("TcpFpProcessor: ignoring previously seen
    /// fingerprint id: %d\n", tfp.fpid); return result.second;`. Returns
    /// true when the fingerprint is newly inserted, false on a dup fpid
    /// (the first-inserted entry STAYS — the emplace keeps-first law,
    /// rna_fingerprint_smb.rs:230-234 precedent: the entry API, NOT
    /// HashMap::insert which would replace). The warning rides the
    /// framework reload_survivor_subscriptions::warning_message bridge
    /// (:803; C48 rna_fingerprint_smb.rs:247-251 + C50/C51 precedents);
    /// %d maps to Arg::I (utils/cfmt.rs:28, the cfmt.rs:33-39/61 int slot).
    pub fn push(&mut self, tfp: &TcpFingerprint) -> bool {
        let inserted = match self.tcp_fps.entry(tfp.fpid) {
            std::collections::hash_map::Entry::Occupied(_) => false,
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(tfp.clone());
                true
            }
        };
        if !inserted {
            // cc:103-104
            warning_message(
                "TcpFpProcessor: ignoring previously seen fingerprint id: %d\n",
                &[Arg::I(tfp.fpid as i64)],
            );
        }
        inserted
    }

    /// Ground h:104-108 (inline) `const TcpFingerprint* get(uint32_t
    /// fpid) const { auto it = tcp_fps.find(fpid); return it !=
    /// tcp_fps.end() ? &it->second : nullptr; }` — the house fold for
    /// const-pointer-or-null is `Option<&TcpFingerprint>` (None ==
    /// nullptr; the C48 find precedent, rna_fingerprint_smb.rs:259-262).
    pub fn get(&self, fpid: u32) -> Option<&TcpFingerprint> {
        self.tcp_fps.get(&fpid)
    }

    /// Ground h:110-112 (inline, cppcheck-suppress unusedFunction "entry
    /// point retained for external, conditional, or test use") `const
    /// TcpFpContainer& get_tcp_fps() const { return tcp_fps; }` — the
    /// container borrow face (ground returns `const TcpFpContainer&`,
    /// h:92 typedef == `std::unordered_map<uint32_t, TcpFingerprint>`;
    /// the port face is `&HashMap<u32, TcpFingerprint>`).
    pub fn get_tcp_fps(&self) -> &HashMap<u32, TcpFingerprint> {
        &self.tcp_fps
    }
}

// cc:44 `static THREAD_LOCAL TcpFpProcessor* tcp_fp_processor = nullptr;` —
// the PER-THREAD processor seat. `THREAD_LOCAL` == `thread_local`
// (main/snort_types.h:70-71). The thread-local pointer shape rides the C48
// precedent (rna_fingerprint_smb.rs:270-273) / C49
// (rna_fingerprint_udp.rs:357-360) (`thread_local! { Cell<*mut T> }`).
// (`//` not `///`: a doc comment cannot attach to the `thread_local!`
// macro expansion.)
thread_local! {
    static TCP_FP_PROCESSOR: std::cell::Cell<*mut TcpFpProcessor> =
        const { std::cell::Cell::new(std::ptr::null_mut()) };
}

/// Ground h:128 `snort::TcpFpProcessor* get_tcp_fp_processor();` / cc:58-61
/// `TcpFpProcessor* get_tcp_fp_processor() { return tcp_fp_processor; }` —
/// the per-thread seat read (raw pointer, matching the house `*mut` seat
/// precedent, rna_fingerprint_smb.rs:275-280 / rna_fingerprint_udp.rs:367-369;
/// the seat holds the pointer, the caller borrows).
pub fn get_tcp_fp_processor() -> *mut TcpFpProcessor {
    TCP_FP_PROCESSOR.with(|c| c.get())
}

/// Ground h:129 `SO_PUBLIC void set_tcp_fp_processor(snort::TcpFpProcessor*);`
/// / cc:63-66 `void set_tcp_fp_processor(TcpFpProcessor* processor) {
/// tcp_fp_processor = processor; }` — the per-thread seat write.
pub fn set_tcp_fp_processor(processor: *mut TcpFpProcessor) {
    TCP_FP_PROCESSOR.with(|c| c.set(processor));
}