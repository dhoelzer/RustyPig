//! arp_module.rs — the `ArpSpoofModule` CLASS face, U76.
//!
//! Ground: network_inspectors/arp_spoof/arp_module.h (84 L, md5
//! 3fdef3d647da33a2bcbe6efdb9a26288) + arp_module.cc (132 L, md5
//! f6890ac97b910e3c09be8135f0cd645b). The statics the class owns
//! (MOD_NAME/MOD_HELP, GID_ARP_SPOOF, the four SIDs, IPMacEntry/
//! ArpSpoofConfig, the parameter tables, s_rules, to_hex_string, the
//! lookup + set/begin/end + config-show helpers) already landed in
//! arp_spoof_impls.rs (rows 470-474) — this file rides them, NEVER
//! re-authors them (one-home law).
//!
//! The ground class face (arp_module.h :53-:83):
//!
//! ```cpp
//! class ArpSpoofModule : public snort::Module
//! {
//! public:
//!     ArpSpoofModule();
//!     ~ArpSpoofModule() override;
//!
//!     bool set(const char*, snort::Value&, snort::SnortConfig*) override;
//!     bool begin(const char*, int, SnortConfig*) override;
//!     bool end(const char*, int, SnortConfig*) override;
//!
//!     ArpSpoofConfig* get_config();
//!
//!     const PegInfo* get_pegs() const override;
//!     PegCount* get_counts() const override;
//!
//!     unsigned get_gid() const override { return GID_ARP_SPOOF; }
//!
//!     const snort::RuleMap* get_rules() const override;
//!     snort::ProfileStats* get_profile() const override;
//!
//!     Usage get_usage() const override { return INSPECT; }
//!
//! private:
//!     ArpSpoofConfig* config = nullptr;
//!     IPMacEntry host = {};
//! };
//! ```
//!
//! DEVIATIONS (ground-cited, one per ground face that cannot ride as-is):
//!
//! (a) The `base: Module` embed. The ground ctor is
//!     `ArpSpoofModule() : Module(MOD_NAME, MOD_HELP, s_params)`
//!     (arp_module.cc :81) — the 3-arg params ctor (framework/module.cc
//!     :65-:70). The Rust twin embeds `Module` and builds it through the
//!     landed `Module::new_params` seat (module.rs :318) with
//!     `Some(&ARP_SPOOF_PARAMS)` (arp_spoof_impls.rs, cc :55-:61) and
//!     `is_list = false` (the 19a IpProtoModule :401 precedent). The
//!     ground's third ctor arg (`s_params`) is the params POINTER; the
//!     Rust `new_params` takes `Option<&'static [Parameter]>` — the
//!     ARP_SPOOF_PARAMS static rides it directly.
//!
//! (b) `get_config()` ownership transfer. Ground (arp_module.cc :101-:106):
//!     `ArpSpoofConfig* temp = config; config = nullptr; return temp;` —
//!     the module hands the heap config to the inspector and nulls its own
//!     pointer. The Rust twin returns `Option<ArpSpoofConfig>` by value and
//!     nulls `self.config` (the take-face; the IpProtoModule data-copy
//!     precedent). The ground's `delete config` in the dtor (cc :85) and
//!     the inspector's `delete config` (arp_spoof.cc :155-:157) have no
//!     Rust owner — the owned value drops with its owner (no manual free).
//!
//! (c) `get_counts()`. Ground (arp_module.cc :131-:132):
//!     `return reinterpret_cast<PegCount*>(&asstats);` — the cc :38
//!     `THREAD_LOCAL SimpleStats asstats` reinterpreted. ProfileStats /
//!     SimpleStats thread-locals have NO landed Rust owner (the 18a
//!     data-free posture, module.rs :216-:219; the U74 capture_module.rs
//!     :20/:271-:274 zero-value posture). The counts face rides the
//!     ModuleVirt `get_counts(&mut self)` seat (row 19a) returning None —
//!     the SAME non-const access modelled the same way the base does; the
//!     `&asstats` reinterpret has no Rust peer. Documented, not forked.
//!
//! (d) `get_profile()`. Ground (arp_module.cc :87-:88):
//!     `return &arpPerfStats;` — the cc :90 (arp_spoof.cc) THREAD_LOCAL
//!     ProfileStats. ProfileStats has NO landed Rust type (module.rs
//!     :216-:219 18a data-free token posture); the pointer face rides the
//!     landed bool seat (module.rs :218, TRUE == non-null) as TRUE — the
//!     IpProtoModule :452-:459 posture.
//!
//! (e) `set`/`begin`/`end` mutation. The ground set() (cc :89-:95) mutates
//!     the `host` member; begin() (cc :107-:113) news config + memsets
//!     host; end() (cc :118-:126) emplace_backs host or flips
//!     check_overwrite. The landed ModuleVirt trait faces are `&self` and
//!     CANNOT carry a mutable write (the sfdaq_module.rs :204 law, the
//!     ips_msg.rs :139-:145 precedent). The write seats ride the INHERENT
//!     `&mut self` faces over the arp_spoof_impls helpers (arp_spoof_set /
//!     arp_spoof_begin / arp_spoof_end) — the trait defaults are never
//!     reached by the arp_spoof write path.

use crate::codecs::codec_module::{C_USAGE_INSPECT, RuleMap};
use crate::framework::counts::{PegCount, PegInfo, SimpleStats};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::value::Value;
use crate::network_inspectors::arp_spoof::arp_spoof_impls::*;

/// ground: arp_module.h :27 `#define GID_ARP_SPOOF 112` — the generator id
/// the eval's queue_event calls carry (arp_spoof.cc :226/:231/:238/:243/
/// :262) and get_gid() returns (arp_module.h :68-:69). One-home: the
/// port_scan GID rides ps_module.rs; the arp_spoof GID has no other Rust
/// seat, so it lands here.
pub const GID_ARP_SPOOF: u32 = 112;

/// ground: arp_module.h :24-:25 the module identity macros.
pub const MOD_NAME: &str = "arp_spoof";
pub const MOD_HELP: &str = "detect ARP attacks and anomalies";

/// ground: arp_module.cc :38 `THREAD_LOCAL SimpleStats asstats;` — the
/// per-thread counter seat get_counts() reinterprets. DEVIATION (c): no
/// thread-local Rust owner (18a posture); the module carries a single
/// SimpleStats instance as the zero-value seat (the U74 capture_module.rs
/// :20/:271-:274 posture). NEVER incremented by the landed faces — the
/// eval's `++asstats.total_packets` (arp_spoof.cc :219) rides the module
/// state, documented as a deviation at the eval face.
pub static ARP_MODULE_STATS: SimpleStats = SimpleStats { total_packets: 0 };

/// ground: arp_module.h :53-:83 `class ArpSpoofModule`.
///
/// The private members (h :81-:82): `ArpSpoofConfig* config = nullptr;`
/// and `IPMacEntry host = {};`. The Rust twin owns `config` as an
/// `Option<ArpSpoofConfig>` (DEVIATION (b)) and `host` as an `IpMacEntry`
/// (the Default zero face == the h :82 `= {}` aggregate init).
pub struct ArpSpoofModule {
    /// the 19a embedded base (module.rs :276) — built by the cc :81
    /// params ctor (DEVIATION (a)).
    base: Module,
    /// h :81 `ArpSpoofConfig* config = nullptr;` — DEVIATION (b): owned
    /// Option, nulled by get_config() (the take-face).
    config: Option<ArpSpoofConfig>,
    /// h :82 `IPMacEntry host = {};` — the set()/begin() write seat.
    host: IpMacEntry,
}

impl ArpSpoofModule {
    /// ground: arp_module.cc :81 `ArpSpoofModule::ArpSpoofModule() :
    /// Module(MOD_NAME, MOD_HELP, s_params) { }` — DEVIATION (a): the
    /// Module::new_params seat over the ARP_SPOOF_PARAMS static,
    /// is_list = false.
    pub fn new() -> ArpSpoofModule {
        ArpSpoofModule {
            base: Module::new_params(MOD_NAME, MOD_HELP, Some(&ARP_SPOOF_PARAMS), false),
            config: None, // h :81 `= nullptr`
            host: IpMacEntry::default(), // h :82 `= {}`
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// ground: arp_module.cc :89-:95 `ArpSpoofModule::set` — `v.is("ip")`
    /// -> host.ipv4_addr = v.get_ip4(); else `v.is("mac")` ->
    /// v.get_mac(host.mac_addr). Always returns true. DEVIATION (e): the
    /// INHERENT &mut face rides arp_spoof_set (the trait &self default
    /// cannot carry the write).
    pub fn set(&mut self, _fqn: &str, v: &mut Value) -> bool {
        arp_spoof_set(&mut self.host, v)
    }

    /// ground: arp_module.cc :107-:113 `ArpSpoofModule::begin` — news
    /// ArpSpoofConfig{check_overwrite=false} if config absent; memset host
    /// to zero. DEVIATION (e): the INHERENT &mut face rides arp_spoof_begin.
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        arp_spoof_begin(&mut self.config, &mut self.host)
    }

    /// ground: arp_module.cc :118-:126 `ArpSpoofModule::end` — idx != 0
    /// emplace_backs host onto ipmel; idx == 0 sets
    /// check_overwrite = !ipmel.empty(). DEVIATION (e): the INHERENT &mut
    /// face rides arp_spoof_end. NOTE the ground dereferences `config`
    /// WITHOUT a null check (cc :121-:124) — the C caller guarantees
    /// begin() ran; the Rust twin rides the Option and returns false when
    /// config is absent (the null-gate posture, documented here, NOT a
    /// silent fork).
    pub fn end(&mut self, _fqn: &str, idx: i32) -> bool {
        match self.config.as_mut() {
            Some(cfg) => arp_spoof_end(cfg, &self.host, idx),
            None => false, // the ground would fault; the Rust null-gate
        }
    }

    /// ground: arp_module.cc :101-:106 `ArpSpoofModule::get_config` —
    /// `ArpSpoofConfig* temp = config; config = nullptr; return temp;` —
    /// the ownership transfer + null-out. DEVIATION (b): returns the owned
    /// value; None when config was already taken/absent.
    pub fn get_config(&mut self) -> Option<ArpSpoofConfig> {
        self.config.take() // cc :103 `config = nullptr;`
    }

    /// ground: arp_module.h :63-:64 `const PegInfo* get_pegs() const
    /// override { return simple_pegs; }` — the single total_packets peg.
    /// One-home: simple_pegs rides module.rs :83-:90 SIMPLE_PEGS (module.cc
    /// :396-:403); NEVER re-authored.
    pub fn get_pegs(&self) -> Option<&'static [PegInfo]> {
        Some(&crate::framework::module::SIMPLE_PEGS)
    }
}

impl Default for ArpSpoofModule {
    fn default() -> Self {
        ArpSpoofModule::new()
    }
}

impl ModuleVirt for ArpSpoofModule {
    /// ground: arp_module.h :67-:69 `unsigned get_gid() const override
    /// { return GID_ARP_SPOOF; }`.
    fn get_gid(&self) -> u32 {
        GID_ARP_SPOOF
    }

    /// ground: arp_module.cc :83-:84 `const RuleMap*
    /// ArpSpoofModule::get_rules() const { return s_rules; }` — the
    /// ARP_SPOOF_RULES static (5 rows incl. the {0,nullptr} terminator).
    /// One-home: RuleMap rides codec_module.rs :253; the table rides
    /// arp_spoof_impls.rs. NEVER re-authored.
    fn get_rules(&self) -> Option<&'static [RuleMap]> {
        Some(&ARP_SPOOF_RULES)
    }

    /// ground: arp_module.h :71-:72 `snort::ProfileStats* get_profile()
    /// const override { return &arpPerfStats; }` — DEVIATION (d): the
    /// bool seat (TRUE == non-null), the IpProtoModule :452-:459 posture.
    fn get_profile(&self) -> bool {
        true
    }

    /// ground: arp_module.h :73-:74 `Usage get_usage() const override
    /// { return INSPECT; }` — rides the 18d landed const (codec_module.rs
    /// :276 C_USAGE_INSPECT), NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_INSPECT
    }

    /// ground: arp_module.cc :131-:132 `PegCount* get_counts() const
    /// override { return reinterpret_cast<PegCount*>(&asstats); }` —
    /// DEVIATION (c): ProfileStats/SimpleStats thread-locals have no
    /// landed Rust owner (18a posture); the counts face rides the ModuleVirt
    /// get_counts(&mut self) seat returning None (the row-19a base model).
    fn get_counts(&mut self) -> Option<&mut [PegCount]> {
        None
    }
}

/// ground: arp_module.cc :128-:129 `const PegInfo*
/// ArpSpoofModule::get_pegs() const { return simple_pegs; }` — the free
/// presence face (the trait face above rides it; the ground's const override
/// returns the SAME simple_pegs table).
pub fn arp_spoof_module_get_pegs() -> Option<&'static [PegInfo]> {
    Some(&crate::framework::module::SIMPLE_PEGS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gid_and_identity() {
        assert_eq!(GID_ARP_SPOOF, 112);
        assert_eq!(MOD_NAME, "arp_spoof");
        assert_eq!(MOD_HELP, "detect ARP attacks and anomalies");
    }

    #[test]
    fn ctor_carries_params() {
        let m = ArpSpoofModule::new();
        // cc :81 the params ctor over MOD_NAME/MOD_HELP/ARP_SPOOF_PARAMS
        assert_eq!(m.base().get_name(), Some("arp_spoof"));
        // h:117-:118 is_table() == (name != nullptr); the params ctor lands
        // a name, so is_table() is TRUE (the ground's table modules ride
        // the SAME ctor — module.cc :65-:70).
        assert!(m.base().is_table());
    }

    #[test]
    fn get_gid_returns_112() {
        let m = ArpSpoofModule::new();
        assert_eq!(ModuleVirt::get_gid(&m), GID_ARP_SPOOF);
    }

    #[test]
    fn get_rules_is_the_static_table() {
        let m = ArpSpoofModule::new();
        let r = ModuleVirt::get_rules(&m).unwrap();
        assert_eq!(r.len(), ARP_SPOOF_RULES.len());
        assert_eq!(r[0].sid, ARPSPOOF_UNICAST_ARP_REQUEST);
        assert_eq!(r[4].sid, 0); // the {0,nullptr} terminator
    }

    #[test]
    fn get_profile_and_usage() {
        let m = ArpSpoofModule::new();
        assert!(ModuleVirt::get_profile(&m)); // DEVIATION (d): TRUE == non-null
        assert_eq!(ModuleVirt::get_usage(&m), C_USAGE_INSPECT);
    }

    #[test]
    fn get_config_transfers_and_nulls() {
        let mut m = ArpSpoofModule::new();
        // no config yet -> None
        assert!(m.get_config().is_none());
        // begin() news the config — ROW-41 LAW (ips_ip_proto_parity_test.rs
        // :29-:31): ModuleVirt is in scope (use super::*), so the bare
        // m.begin() would hijack to the TRAIT default (&self, no write);
        // the INHERENT &mut self face rides the qualified call.
        assert!(ArpSpoofModule::begin(&mut m, "", 1));
        let cfg = m.get_config();
        assert!(cfg.is_some(), "begin() must news the config");
        assert!(!cfg.as_ref().unwrap().check_overwrite);
        // get_config() nulled the owner -> second take is None
        assert!(m.get_config().is_none());
    }

    #[test]
    fn set_begin_end_round_trip() {
        let mut m = ArpSpoofModule::new();
        // ROW-41 LAW (ips_ip_proto_parity_test.rs :29-:31): the write seats
        // ride the INHERENT &mut self faces via qualified calls — ModuleVirt
        // is in scope (use super::*), so bare m.begin()/m.set()/m.end()
        // would hijack to the TRAIT &self defaults (no write).
        assert!(ArpSpoofModule::begin(&mut m, "", 0)); // news config, zeroes host
        // set ip then mac then end(idx=1) pushes
        let p_ip = Box::leak(Box::new(crate::framework::parameter::Parameter {
            name: Some("ip"),
            ptype: crate::framework::parameter::Type::PtIp4,
            deflt: None,
        }));
        let mut v_ip = Value::from_u64(0x0a0a0a0a);
        v_ip.set_param(p_ip);
        assert!(ArpSpoofModule::set(&mut m, "", &mut v_ip));
        let p_mac = Box::leak(Box::new(crate::framework::parameter::Parameter {
            name: Some("mac"),
            ptype: crate::framework::parameter::Type::PtMac,
            deflt: None,
        }));
        // get_mac() (value.rs :519-:525) copies str when len == 6; the PT_MAC
        // seat lands the 6 raw bytes via a 6-byte string payload.
        let mut v_mac = Value::from_str("\u{1}\u{2}\u{3}\u{4}\u{5}\u{6}");
        v_mac.set_param(p_mac);
        assert!(ArpSpoofModule::set(&mut m, "", &mut v_mac));
        assert!(ArpSpoofModule::end(&mut m, "", 1)); // idx != 0 -> push host
        let cfg = m.get_config().unwrap();
        assert_eq!(cfg.ipmel.len(), 1);
        assert_eq!(cfg.ipmel[0].ipv4_addr, 0x0a0a0a0a);
        assert_eq!(cfg.ipmel[0].mac_addr, v_mac.get_mac());
    }

    #[test]
    fn end_without_begin_is_false() {
        // the ground would fault (cc :121 derefs config); the Rust
        // null-gate returns false (DEVIATION documented at end()).
        let mut m = ArpSpoofModule::new();
        // ROW-41 LAW: qualified call rides the INHERENT &mut self face.
        assert!(!ArpSpoofModule::end(&mut m, "", 1));
    }

    #[test]
    fn get_pegs_is_simple_pegs() {
        let m = ArpSpoofModule::new();
        let pegs = m.get_pegs().unwrap();
        // module.cc :396-:403: one real peg ("packets") + the END sentinel
        assert_eq!(pegs.len(), 2);
        assert_eq!(pegs[0].name, "packets");
        assert_eq!(pegs[0].help, "total packets");
    }
}