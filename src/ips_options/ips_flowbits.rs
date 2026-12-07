//! Row 56 — `ips_options/ips_flowbits.cc` (557 L, md5
//! `df987f368c2473895211cbc5c73f859a`, WITH a ground header
//! `ips_flowbits.h` — the THREE exported faces `flowbits_setter` /
//! `get_flowbits_dependencies` / `flowbits_counts`).
//!
//! THE ONLY body of the fleet that carries a FILE-SCOPE MUTABLE REGISTRY:
//! the cc:52-:53 `static std::vector<std::string> bit_keys;` +
//! `static std::unordered_map<std::string, FlowBit> bit_map;` pair (the
//! name->id interning table + the set/check counters), walked by the cc:322
//! `flowbits_counts` audit and read by the cc:295 `get_dependencies`
//! id->name leg. The id sequence is `bit_map.size() - 1` over the ground's
//! insertion-ordered unordered_map — the landed face rides the insertion
//! ORDER (the id numbering law; the map iteration order is NOT pinned by the
//! ground and never needs to be).
//!
//! THE ONLY body whose eval (cc:232-:283) reads the FLOW bitop seat
//! (`p->flow` cc:236 + `p->flow->bitop` cc:239) and LAZILY ALLOCATES it
//! (cc:277 `bitop = p->flow->bitop = new BitOp(config->max);`); the Packet
//! and Flow owners are NOT landed (the row-20 cited-face law; KNOWN
//! DEVIATIONS :642), so the eval rides the row-scoped FlowBitsEvalReadFace
//! (the dsize/ack/flags + cvs EvalReadFace precedent — has_flow + the
//! Option<&mut BitOp> bitop seat; BitOp ITSELF IS landed, helpers/bitop.rs).
//!
//! THE ONLY option whose config seat is a HEAP-owned `FlowBitCheck*`
//! (cc:162) that the dtor (cc:171) `delete config;`s and the ctor (cc:514)
//! drains through `FlowbitsModule::get_data()` (cc:489-:494 — the tmp +
//! null-out drain, the tag :291 get_data-drain posture).
//!
//! THE ONLY api (cc:528-:551) whose features slot is API_RESERVED (0) —
//! NOT PLUGIN_SO_RELOAD — so the record rides features 0 (the base_api.h
//! :48 face); the opt_type is DETECTION (cc:542), max_per_rule/protos
//! `0, 0,` (cc:543).
//!
//! DEVIATIONS (row 56):
//! * the cc:234 `RuleProfile profile(flowbits_profile);` + the cc:54
//!   `static THREAD_LOCAL ProfileStats flowbits_profile;` have NO landed
//!   owner (the profiler layer is data-free, 18a posture); get_profile
//!   (cc:443-:444) returns the NON-NULL pointer to the thread-local, so it
//!   rides the landed bool seat (module.rs :218 TRUE==non-null) as TRUE (the
//!   ip_proto :458 / rpc :540 / cvs :547 posture).
//! * the ParseError faces (cc:96, :103, :110-:111, :118-:119, :126, :378)
//!   are UN-LANDED (messages.rs :214 `parse_error` is the log face, NOT a
//!   throwing type — the isdataat :52-:54 / flags :304 posture); the
//!   ground's early-return legs ride presence cites.
//! * the cc:295-:304 `get_dependencies` id->name leg reads the cc:52
//!   `bit_keys` vector; the landed face reads the landed registry seat.
//! * the cc:437 `~FlowbitsModule() override { delete fbc; }` + cc:508
//!   `delete fb;` + cc:525 `delete p;` delete faces ride the presence
//!   slots; the landed faces are no-ops over the owned types.
//! * the cc:21-:23 `#ifdef HAVE_CONFIG_H` dialect gate carries as a
//!   deviation (the cvs :30-:32 posture).

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::framework::codec::API_RESERVED;
use crate::framework::cursor::Cursor;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    EvalStatus, IpsApiRecord, IpsApiTable, IpsOption, OptionType, IPSAPI_SIZEOF_IPS_API,
    IPSAPI_VERSION, PT_IPS_OPTION, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::hash::{finalize, mix};
use crate::helpers::bitop::BitOp;
use std::cell::RefCell;
use std::collections::HashMap;

// ============================================================================
// cc:40 `#define s_name "flowbits"`
// ============================================================================

/// cc:40 `#define s_name "flowbits"`.
pub const FLOWBITS_S_NAME: &str = "flowbits";

// ============================================================================
// cc:42-:50 `struct FlowBit { uint16_t id = 65535; uint16_t sets = 0;
// uint16_t checks = 0; bool is_new() { return id == 65535; } };` — the
// registry entry. The ground's is_new() sentinel is id==65535 (u16::MAX).
// ============================================================================

/// cc:42-:50 the FlowBit registry entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowBit {
    /// cc:44 `uint16_t id = 65535;` — the 65535 sentinel = not-yet-numbered.
    pub id: u16,
    /// cc:45 `uint16_t sets = 0;`
    pub sets: u16,
    /// cc:46 `uint16_t checks = 0;`
    pub checks: u16,
}

impl FlowBit {
    /// cc:48-:49 `bool is_new() { return id == 65535; }` — the not-yet-
    /// numbered sentinel.
    pub fn is_new(&self) -> bool {
        self.id == 65535
    }
}

impl Default for FlowBit {
    /// cc:44-:46 the default seat: id=65535, sets=0, checks=0.
    fn default() -> FlowBit {
        FlowBit {
            id: 65535,
            sets: 0,
            checks: 0,
        }
    }
}

// ============================================================================
// cc:52-:53 `static std::vector<std::string> bit_keys;` +
// `static std::unordered_map<std::string, FlowBit> bit_map;` — the
// FILE-SCOPE MUTABLE REGISTRY. Lands as a module-scoped thread_local! pair
// (the replace :328 / sd_pattern :221 thread_local! precedent). The id
// numbering (cc:356 `flow_bit.id = bit_map.size() - 1;`) rides the
// INSERTION order (the vector), the ground's unordered_map iteration order
// is NOT pinned and never read by id.
// ============================================================================

thread_local! {
    /// cc:52 `static std::vector<std::string> bit_keys;` — the insertion-
    /// ordered id->name vector.
    static BIT_KEYS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    /// cc:53 `static std::unordered_map<std::string, FlowBit> bit_map;` —
    /// the name->FlowBit registry.
    static BIT_MAP: RefCell<HashMap<String, FlowBit>> =
        RefCell::new(HashMap::new());
}

/// cc:52-:53 the registry reset face — the twin's isolation hook (the ground
/// statics live for the process; the landed seats are thread-locals the twin
/// clears between cases).
pub fn flowbits_registry_reset() {
    BIT_KEYS.with(|k| k.borrow_mut().clear());
    BIT_MAP.with(|m| m.borrow_mut().clear());
}

/// cc:52-:53 the registry face pair — (bit_keys.len(), bit_map.len()) for the
/// twin + the get_dependencies assert leg.
pub fn flowbits_registry_sizes() -> (usize, usize) {
    BIT_KEYS.with(|k| (k.borrow().len(), BIT_MAP.with(|m| m.borrow().len())))
}

// ============================================================================
// cc:60-:79 `struct FlowBitCheck { enum Op { SET, UNSET, IS_SET, IS_NOT_SET,
// NO_ALERT }; FlowBitCheck(Op t) : type(t) { } ... };` — the option config
// seat. The Op enum rides the landed enum face; the ground ctor cc:64 sets
// ONLY type (ids/max/or_bits default-init: empty vector, 0, false).
// ============================================================================

/// cc:62 `enum Op { SET, UNSET, IS_SET, IS_NOT_SET, NO_ALERT };` — the
/// bit-operation discriminator. Lands as a repr(u8) enum (the set() cc:469
/// `static_cast<FlowBitCheck::Op>(v.get_uint8())` rides the u8 seat).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FlowBitOp {
    /// cc:62 `SET` (= 0)
    Set = 0,
    /// cc:62 `UNSET` (= 1)
    Unset = 1,
    /// cc:62 `IS_SET` (= 2)
    IsSet = 2,
    /// cc:62 `IS_NOT_SET` (= 3)
    IsNotSet = 3,
    /// cc:62 `NO_ALERT` (= 4)
    NoAlert = 4,
}

/// cc:60-:79 the FlowBitCheck config seat. The ground ctor cc:64
/// `FlowBitCheck(Op t) : type(t) { }` sets ONLY type; ids/max/or_bits
/// default-init (cc:75-:77).
#[derive(Debug, Clone)]
pub struct FlowBitCheck {
    /// cc:75 `std::vector<uint16_t> ids;` — the bit-id list.
    pub ids: Vec<u16>,
    /// cc:76 `uint16_t max = 0;` — the max id seen (the cc:277 BitOp size).
    pub max: u16,
    /// cc:77 `bool or_bits = false;` — the '|' (any-of) vs '&' (all-of) flag.
    pub or_bits: bool,
    /// cc:78 `Op type;` — the cc:64 ctor seat.
    pub r#type: FlowBitOp,
}

impl FlowBitCheck {
    /// cc:64 `FlowBitCheck(Op t) : type(t) { }` — the ground ctor; ids/max/
    /// or_bits default-init (cc:75-:77).
    pub fn new(t: FlowBitOp) -> FlowBitCheck {
        FlowBitCheck {
            ids: Vec::new(), // cc:75 `std::vector<uint16_t> ids;`
            max: 0,          // cc:76 `uint16_t max = 0;`
            or_bits: false,  // cc:77 `bool or_bits = false;`
            r#type: t,       // cc:64 `: type(t)`
        }
    }

    /// cc:67-:68 `bool is_setter() const { return type == SET or type ==
    /// UNSET; }`
    pub fn is_setter(&self) -> bool {
        self.r#type == FlowBitOp::Set || self.r#type == FlowBitOp::Unset
    }

    /// cc:70-:71 `bool is_checker() const { return type == IS_SET or type ==
    /// IS_NOT_SET; }`
    pub fn is_checker(&self) -> bool {
        self.r#type == FlowBitOp::IsSet || self.r#type == FlowBitOp::IsNotSet
    }

    /// cc:81-:86 `void FlowBitCheck::add(uint16_t id) { ids.push_back(id);
    /// if ( id > max ) max = id; }`
    pub fn add(&mut self, id: u16) {
        self.ids.push(id); // cc:83 `ids.push_back(id);`
        if id > self.max {
            self.max = id; // cc:84-:85 `if ( id > max ) max = id;`
        }
    }

    /// cc:88-:130 `bool FlowBitCheck::validate()` — the per-op syntax gate.
    /// The ParseError faces (cc:96, :103, :110-:111, :118-:119, :126) are
    /// UN-LANDED (messages.rs :214 parse_error is the log face, NOT a
    /// throwing type — the isdataat :52-:54 posture); the ground's
    /// early-return legs ride presence cites, the fall-through returns false.
    pub fn validate(&self) -> bool {
        match self.r#type {
            // cc:92-:97 `case SET: if ( !or_bits and !ids.empty() ) return
            // true; ParseError(...); break;`
            FlowBitOp::Set => {
                if !self.or_bits && !self.ids.is_empty() {
                    return true; // cc:93-:94
                }
                // cc:96 ParseError("set uses syntax: flowbits:set,bit[&bit].")
                // — un-landed (presence cite); fall through to false.
            }
            // cc:99-:104 `case UNSET: ...`
            FlowBitOp::Unset => {
                if !self.or_bits && !self.ids.is_empty() {
                    return true; // cc:100-:101
                }
                // cc:103 ParseError("unset uses syntax: ...") — un-landed.
            }
            // cc:106-:112 `case IS_SET: if ( !ids.empty() ) return true;
            // ParseError(...); break;`
            FlowBitOp::IsSet => {
                if !self.ids.is_empty() {
                    return true; // cc:107-:108
                }
                // cc:110-:111 ParseError("isset uses syntax: ...") — un-landed.
            }
            // cc:114-:120 `case IS_NOT_SET: ...`
            FlowBitOp::IsNotSet => {
                if !self.ids.is_empty() {
                    return true; // cc:115-:116
                }
                // cc:118-:119 ParseError("isnotset uses syntax: ...") — un-landed.
            }
            // cc:122-:127 `case NO_ALERT: if ( ids.empty() ) return true;
            // ParseError(...); break;`
            FlowBitOp::NoAlert => {
                if self.ids.is_empty() {
                    return true; // cc:123-:124
                }
                // cc:126 ParseError("noalert uses syntax: flowbits:noalert.")
                // — un-landed.
            }
        }
        false // cc:129 `return false;`
    }
}

// ============================================================================
// cc:136-:163 `class FlowBitsOption : public IpsOption` — the option body.
// The ctor cc:139-:141 `FlowBitsOption(FlowBitCheck* c) : IpsOption(s_name,
// RULE_OPTION_TYPE_FLOWBIT), config(c) { }` — name=flowbits, type=FLOWBIT
// (the landed OptionType::Flowbit, ips_option.rs :17), config = the heap
// seat. hash cc:174-:209 (the ids-window mix); operator== cc:211-:230; eval
// cc:232-:283.
// ============================================================================

/// cc:136-:163 the FlowBitsOption — the heap-config option. The ground
/// `config` is a `FlowBitCheck*` (cc:162) the dtor (cc:171) deletes; the
/// landed face rides the owned FlowBitCheck (the owned-type law — the drain
/// transfers ownership at the ctor).
pub struct FlowBitsOption {
    /// cc:139-:141 `IpsOption(s_name, RULE_OPTION_TYPE_FLOWBIT)` — name=
    /// flowbits, type=FLOWBIT.
    base: IpsOption,
    /// cc:162 `FlowBitCheck* config;` — the heap seat the ctor drains; the
    /// landed face rides the owned body.
    config: FlowBitCheck,
}

impl FlowBitsOption {
    /// cc:139-:141 the ground ctor over the drained FlowBitCheck.
    pub fn new(config: FlowBitCheck) -> FlowBitsOption {
        FlowBitsOption {
            base: IpsOption::new(FLOWBITS_S_NAME, OptionType::Flowbit),
            config,
        }
    }

    /// the 19a embedded-base read face.
    pub fn base(&self) -> &IpsOption {
        &self.base
    }

    /// the config seat read face (the is_setter/is_checker/get_dependencies
    /// legs ride it).
    pub fn config(&self) -> &FlowBitCheck {
        &self.config
    }

    /// cc:150-:151 `bool is_setter() const { return config->is_setter(); }`
    pub fn is_setter(&self) -> bool {
        self.config.is_setter()
    }

    /// cc:153-:154 `bool is_checker() const { return config->is_checker(); }`
    pub fn is_checker(&self) -> bool {
        self.config.is_checker()
    }

    /// cc:174-:209 `uint32_t FlowBitsOption::hash() const` — a = or_bits?1:0,
    /// b = config->type, c = IpsOption::hash(); ONE mix (cc:180), then the
    /// ids window loop (cc:185-:195 — a sliding 3-wide add+mix), then the
    /// j==1 / j==2 tails (cc:196-:205), then finalize (cc:207), return c
    /// (cc:208). The ground's `unsigned` a/b/c ride u32 (the hash-wrap law —
    /// the adds wrap).
    pub fn hash(&self) -> u32 {
        let mut a: u32 = if self.config.or_bits { 1 } else { 0 }; // cc:176
        let mut b: u32 = self.config.r#type as u32; // cc:177 `config->type`
        let mut c: u32 = self.base.hash(); // cc:178 `IpsOption::hash()`

        mix(&mut a, &mut b, &mut c); // cc:180 `mix(a,b,c);`

        // cc:182-:195 `unsigned i; unsigned j = 0; for (i=0, j=0;
        // i < config->ids.size(); i++, j++) { if (j >= 3) { a += ids[i-2];
        // b += ids[i-1]; c += ids[i]; mix(a,b,c); j -= 3; } }`
        let mut i: usize = 0;
        let mut j: u32 = 0;
        while i < self.config.ids.len() {
            if j >= 3 {
                a = a.wrapping_add(self.config.ids[i - 2] as u32); // cc:189
                b = b.wrapping_add(self.config.ids[i - 1] as u32); // cc:190
                c = c.wrapping_add(self.config.ids[i] as u32); // cc:191
                mix(&mut a, &mut b, &mut c); // cc:192
                j -= 3; // cc:193
            }
            i += 1; // cc:185 `i++`
            j += 1; // cc:185 `j++`
        }

        // cc:196-:200 `if (1 == j) { a += ids[size-1]; b += ids.size(); }`
        if j == 1 {
            a = a.wrapping_add(self.config.ids[self.config.ids.len() - 1] as u32);
            b = b.wrapping_add(self.config.ids.len() as u32);
        }
        // cc:201-:205 `else if (2 == j) { a += ids[size-2]; b +=
        // ids[size-1] | ids.size() << 16; }`
        else if j == 2 {
            a = a.wrapping_add(self.config.ids[self.config.ids.len() - 2] as u32);
            b = b.wrapping_add((self.config.ids[self.config.ids.len() - 1] as u32)
                | ((self.config.ids.len() as u32) << 16));
        }

        finalize(&mut a, &mut b, &mut c); // cc:207 `finalize(a,b,c);`
        c // cc:208 `return c;`
    }

    /// cc:211-:230 `bool FlowBitsOption::operator==(const IpsOption& ips)
    /// const` — the base-name gate (cc:213-:214), then the ids-size /
    /// or_bits / type triple gate (cc:218-:221), then the elementwise ids
    /// compare (cc:223-:227). The ground's `IpsOption::operator==(ips)` is
    /// the base NAME compare (ips_option.h) — the landed option_eq.
    pub fn option_eq(&self, rhs: &IpsOption, rhs_config: &FlowBitCheck) -> bool {
        if !self.base.option_eq(rhs) {
            return false; // cc:213-:214 `if ( !IpsOption::operator==(ips) ) return false;`
        }
        if self.config.ids.len() != rhs_config.ids.len()
            || self.config.or_bits != rhs_config.or_bits
            || self.config.r#type != rhs_config.r#type
        {
            return false; // cc:218-:221 the triple gate
        }
        for i in 0..self.config.ids.len() {
            if self.config.ids[i] != rhs_config.ids[i] {
                return false; // cc:225-:226 the elementwise leg
            }
        }
        true // cc:229 `return true;`
    }

    /// cc:232-:283 `IpsOption::EvalStatus FlowBitsOption::eval(Cursor&,
    /// Packet* p)` — the flow-bitop eval. The Cursor& arg is UNNAMED (never
    /// read); the cc:234 RuleProfile rides the data-free profiler posture
    /// (the profile() local is dropped). The cc:236 `!p->flow` + cc:239
    /// `p->flow->bitop` + cc:277 lazy-alloc legs ride the row-scoped
    /// FlowBitsEvalReadFace (the Packet/Flow owners NOT landed — row 20 law).
    pub fn eval(&self, _c: &mut Cursor, p: &mut FlowBitsEvalReadFace) -> EvalStatus {
        // cc:234 `RuleProfile profile(flowbits_profile);` — profiler seat NOT
        // landed (data-free posture); the local is dropped.
        if !p.has_flow {
            return EvalStatus::NoMatch; // cc:236-:237 `if ( !p->flow ) return NO_MATCH;`
        }

        // cc:239 `BitOp* bitop = p->flow->bitop;` — the Option<&mut BitOp> seat.
        // cc:242-:273 the no-bit ops switch.
        match self.config.r#type {
            // cc:244-:245 `case SET: break;` — falls through to the set leg.
            FlowBitOp::Set => {}
            // cc:247-:254 `case UNSET: if ( !bitop ) return MATCH; for ( auto
            // id : config->ids ) bitop->clear(id); return MATCH;`
            FlowBitOp::Unset => {
                let bitop = match p.bitop.as_deref_mut() {
                    Some(b) => b,
                    None => return EvalStatus::Match, // cc:248-:249 `if ( !bitop ) return MATCH;`
                };
                for &id in &self.config.ids {
                    bitop.clear(id as usize); // cc:251-:252 `bitop->clear(id);`
                }
                return EvalStatus::Match; // cc:254 `return MATCH;`
            }
            // cc:256-:263 `case IS_SET: if ( !bitop ) return FAILED_BIT; if
            // ( is_set(bitop) ) return MATCH; return FAILED_BIT;`
            FlowBitOp::IsSet => {
                let bitop = match p.bitop.as_deref() {
                    Some(b) => b,
                    None => return EvalStatus::FailedBit, // cc:257-:258
                };
                if self.is_set(bitop) {
                    return EvalStatus::Match; // cc:260-:261
                }
                return EvalStatus::FailedBit; // cc:263
            }
            // cc:265-:269 `case IS_NOT_SET: if ( !bitop or !is_set(bitop) )
            // return MATCH; return FAILED_BIT;`
            FlowBitOp::IsNotSet => {
                let bitop = p.bitop.as_deref();
                if bitop.is_none() || !self.is_set(bitop.unwrap()) {
                    return EvalStatus::Match; // cc:266-:267
                }
                return EvalStatus::FailedBit; // cc:269
            }
            // cc:271-:272 `case NO_ALERT: return NO_ALERT;`
            FlowBitOp::NoAlert => return EvalStatus::NoAlert,
        }

        // cc:276-:277 `if ( !bitop ) bitop = p->flow->bitop = new
        // BitOp(config->max);` — the lazy alloc (the Option seat takes the
        // new BitOp; the ground's flow->bitop write rides the seat).
        if p.bitop.is_none() {
            p.bitop = Some(Box::new(BitOp::new(self.config.max as usize)));
        }
        let bitop = p.bitop.as_mut().unwrap();

        // cc:279-:280 `for ( auto id : config->ids ) bitop->set(id);`
        for &id in &self.config.ids {
            bitop.set(id as usize);
        }

        EvalStatus::Match // cc:282 `return MATCH;`
    }

    /// cc:285-:293 `bool FlowBitsOption::is_set(BitOp* bitop)` — the or_bits
    /// any-of (cc:287-:289) vs the all-of none_of (cc:291-:292) gate.
    fn is_set(&self, bitop: &BitOp) -> bool {
        if self.config.or_bits {
            // cc:287-:289 `std::any_of(..., [&bitop](uint16_t id){ return
            // bitop->is_set(id); })`
            self.config.ids.iter().any(|&id| bitop.is_set(id as usize))
        } else {
            // cc:291-:292 `std::none_of(..., [&bitop](uint16_t id){ return
            // !bitop->is_set(id); })`
            !self.config.ids.iter().any(|&id| !bitop.is_set(id as usize))
        }
    }

    /// cc:295-:304 `void FlowBitsOption::get_dependencies(bool& set,
    /// std::vector<std::string>& bits)` — set = config->is_setter()
    /// (cc:297), then for each id the cc:301 `assert(id < bit_keys.size());`
    /// then cc:302 `bits.emplace_back(bit_keys[id]);` leg. The assert rides
    /// `debug_assert` (the C-assert posture); the id->name leg reads the
    /// landed registry seat.
    pub fn get_dependencies(&self, bits: &mut Vec<String>) -> bool {
        let set = self.config.is_setter(); // cc:297 `set = config->is_setter();`
        for &id in &self.config.ids {
            debug_assert!(
                (id as usize) < flowbits_registry_sizes().0,
                "ips_flowbits.cc:301 C assert(id < bit_keys.size())"
            );
            // cc:302 `bits.emplace_back(bit_keys[id]);` — the registry read.
            let name = BIT_KEYS.with(|k| k.borrow().get(id as usize).cloned());
            if let Some(n) = name {
                bits.push(n);
            }
        }
        set
    }
}

// ============================================================================
// cc:232-:283 the eval packet-runtime READ face (row-scoped, the dsize/ack/
// flags + cvs EvalReadFace precedent). The full snort::Packet + Flow owners
// are NOT landed (row 20 law; KNOWN DEVIATIONS :642), so the eval rides a
// row-scoped read face: the cc:236 `!p->flow` leg + the cc:239/277
// `p->flow->bitop` seat. BitOp ITSELF IS landed (helpers/bitop.rs).
// ============================================================================

/// The row-scoped packet READ face the cc:232-:283 eval touches:
///   * has_flow carries the cc:236 `!p->flow` leg (flow.h :504
///     `BitOp* bitop = nullptr;` — the Flow owner is NOT landed).
///   * bitop carries the cc:239 `p->flow->bitop` + cc:277 lazy-alloc seat
///     (the Option<&mut BitOp>; None == the ground nullptr).
#[derive(Debug, Default)]
pub struct FlowBitsEvalReadFace {
    /// flow.h :504 the `p->flow` presence gate (cc:236).
    pub has_flow: bool,
    /// flow.h :504 `BitOp* bitop = nullptr;` — the cc:239/277 bitop seat.
    pub bitop: Option<Box<BitOp>>,
}

// ============================================================================
// cc:310-:343 the THREE exported faces (the ground header ips_flowbits.h).
// ============================================================================

/// cc:310-:314 `bool flowbits_setter(void* option_data) { const
/// FlowBitsOption* p = (FlowBitsOption*)option_data; return p->is_setter();
/// }` — the exported setter face. The ground's void* cast rides the &
/// FlowBitsOption seat.
pub fn flowbits_setter(opt: &FlowBitsOption) -> bool {
    opt.is_setter()
}

/// cc:316-:320 `void get_flowbits_dependencies(void* option_data, bool& set,
/// std::vector<std::string>& bits) { FlowBitsOption* p =
/// (FlowBitsOption*)option_data; p->get_dependencies(set, bits); }` — the
/// exported dependency face; rides the &mut Vec<String> out-seat.
pub fn get_flowbits_dependencies(opt: &FlowBitsOption, bits: &mut Vec<String>) -> bool {
    opt.get_dependencies(bits) // cc:319 `p->get_dependencies(set, bits);`
}

/// cc:322-:343 `void flowbits_counts(unsigned& total, unsigned& unchecked,
/// unsigned& unset)` — the cc:326-:340 bit_map audit (the set-not-checked +
/// checked-not-set warn legs) + the cc:342 `total = bit_map.size();`. The
/// ParseWarning faces (cc:330-:331, :336-:337) are UN-LANDED (messages.rs
/// :203 parse_warning is the log face — the isdataat posture); the ground's
/// warn legs ride presence cites, the counts still accumulate. Lands as the
/// (total, unchecked, unset) triple.
pub fn flowbits_counts() -> (u32, u32, u32) {
    let mut unchecked: u32 = 0;
    let mut unset: u32 = 0;
    let mut total: u32 = 0;

    BIT_MAP.with(|m| {
        let map = m.borrow();
        for it in map.values() {
            // cc:328-:333 `if ((it.second.sets > 0) and (it.second.checks ==
            // 0)) { ParseWarning(...); unchecked++; }`
            if it.sets > 0 && it.checks == 0 {
                unchecked += 1; // cc:332 `unchecked++;`
            }
            // cc:334-:339 `else if ((it.second.checks > 0) and (it.second.sets
            // == 0)) { ParseWarning(...); unset++; }`
            else if it.checks > 0 && it.sets == 0 {
                unset += 1; // cc:338 `unset++;`
            }
        }
        total = map.len() as u32; // cc:342 `total = bit_map.size();`
    });

    (total, unchecked, unset)
}

// ============================================================================
// cc:349-:367 `static FlowBit* get_bit(const char* bit, const
// FlowBitCheck* check)` — the registry interning face. cc:352 `FlowBit&
// flow_bit = bit_map[bit];` (the default-insert); cc:354-:358 the is_new()
// number leg (`flow_bit.id = bit_map.size() - 1; bit_keys.emplace_back(bit);`);
// cc:360-:364 the sets/checks bump. Lands over the thread_local! seats;
// returns the (id, sets, checks) snapshot the parse_flowbits add() leg rides.
// ============================================================================

/// cc:349-:367 the get_bit interning face — returns the FlowBit id the
/// parse_flowbits cc:389/403/410 `check->add(flow_bit->id)` leg rides.
pub fn get_bit(bit: &str, check: &FlowBitCheck) -> u16 {
    // cc:352 `FlowBit& flow_bit = bit_map[bit];` — the default-insert.
    BIT_MAP.with(|m| {
        let mut map = m.borrow_mut();
        let entry = map.entry(bit.to_string()).or_default();
        // cc:354-:358 `if ( flow_bit.is_new() ) { flow_bit.id =
        // bit_map.size() - 1; bit_keys.emplace_back(bit); }`
        if entry.is_new() {
            // the id = the insertion-order index (bit_map.size() - 1 over the
            // INSERTION-ordered vector, the id-numbering law)
            let new_id = BIT_KEYS.with(|k| {
                let mut keys = k.borrow_mut();
                let id = keys.len() as u16;
                keys.push(bit.to_string()); // cc:357 `bit_keys.emplace_back(bit);`
                id
            });
            entry.id = new_id; // cc:356 `flow_bit.id = bit_map.size() - 1;`
        }
        // cc:360-:361 `if ( check->is_setter() ) flow_bit.sets++;`
        if check.is_setter() {
            entry.sets += 1;
        }
        // cc:363-:364 `else if ( check->is_checker() ) flow_bit.checks++;`
        else if check.is_checker() {
            entry.checks += 1;
        }
        entry.id
    })
}

/// cc:369-:413 `static bool parse_flowbits(const char* flowbits_names,
/// FlowBitCheck* check)` — the '|' (or) / '&' (and) / bare single-bit parse.
/// The cc:371 `assert(flowbits_names);` rides debug_assert. The '|'+'&'
/// conflict (cc:376-:380) rides the un-landed ParseError presence cite +
/// returns false. The token walk rides the landed split_whitespace (the
/// ground's `ss >> tok` whitespace-token leg).
pub fn parse_flowbits(flowbits_names: &str, check: &mut FlowBitCheck) -> bool {
    debug_assert!(
        !flowbits_names.is_empty(),
        "ips_flowbits.cc:371 C assert(flowbits_names)"
    );

    if flowbits_names.contains('|') {
        // cc:376-:380 `if ( strchr(flowbits_names, '&') ) { ParseError("...
        // '|' and '&' are used together."); return false; }`
        if flowbits_names.contains('&') {
            // ParseError un-landed (presence cite); cc:379 `return false;`
            return false;
        }
        // cc:381-:390 `std::string bits = flowbits_names; std::replace(bits,
        // '|', ' '); stringstream ss(bits); while ( ss >> tok ) { flow_bit =
        // get_bit(tok, check); check->add(flow_bit->id); }`
        for tok in flowbits_names.replace('|', " ").split_whitespace() {
            let id = get_bit(tok, check);
            check.add(id); // cc:389 `check->add(flow_bit->id);`
        }
        check.or_bits = true; // cc:391 `check->or_bits = true;`
    } else if flowbits_names.contains('&') {
        // cc:393-:405 the '&' (all-of) leg — same token walk, or_bits=false.
        for tok in flowbits_names.replace('&', " ").split_whitespace() {
            let id = get_bit(tok, check);
            check.add(id); // cc:403 `check->add(flow_bit->id);`
        }
        check.or_bits = false; // cc:405 `check->or_bits = false;`
    } else {
        // cc:407-:411 the bare single-bit leg.
        let id = get_bit(flowbits_names, check);
        check.add(id); // cc:410 `check->add(flow_bit->id);`
    }
    true // cc:412 `return true;`
}

// ============================================================================
// cc:419-:428 `static const Parameter s_params[]` — the ~op PT_ENUM +
// ~bits PT_STRING over the PT_MAX sentinel. The help slot rides a cite (the
// landed Parameter carries NO help seat — the row-46/55 posture).
// ============================================================================

/// cc:419-:428 the s_params face — ~op PT_ENUM + ~bits PT_STRING + PT_MAX.
pub static FLOWBITS_S_PARAMS: &[Parameter] = &[
    // cc:421-:422 `{ "~op", Parameter::PT_ENUM, "set | unset | isset |
    // isnotset | noalert", nullptr, "bit operation or noalert (no bits)" }`
    Parameter {
        name: Some("~op"),
        ptype: PtType::PtEnum,
        deflt: None,
    },
    // cc:424-:425 `{ "~bits", Parameter::PT_STRING, nullptr, nullptr, "bit
    // [|bit]* or bit [&bit]*" }`
    Parameter {
        name: Some("~bits"),
        ptype: PtType::PtString,
        deflt: None,
    },
    // cc:427 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`.
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc:430-:431 `#define s_help "rule option to set and test arbitrary
/// boolean flags"`.
pub const FLOWBITS_S_HELP: &str = "rule option to set and test arbitrary boolean flags";

// ============================================================================
// cc:433-:455 `class FlowbitsModule : public Module` — the config-seat
// module with the begin/set/end faces.
// ============================================================================

/// cc:433-:455 the FlowbitsModule — the op/bits/fbc config seat. The ground
/// cc:452-:454 `FlowBitCheck::Op op = FlowBitCheck::Op::SET; std::string
/// bits; FlowBitCheck* fbc = nullptr;`.
pub struct FlowbitsModule {
    base: Module,
    /// cc:452 `FlowBitCheck::Op op = FlowBitCheck::Op::SET;`
    pub op: FlowBitOp,
    /// cc:453 `std::string bits;`
    pub bits: String,
    /// cc:454 `FlowBitCheck* fbc = nullptr;` — the built config seat (None ==
    /// the ground nullptr); the landed face rides the owned Option.
    pub fbc: Option<FlowBitCheck>,
}

impl FlowbitsModule {
    /// cc:436 `FlowbitsModule() : Module(s_name, s_help, s_params) { }` —
    /// the ground ctor over the three statics; cc:452-:454 the members
    /// default (op=SET, bits="", fbc=nullptr).
    pub fn new() -> FlowbitsModule {
        FlowbitsModule {
            base: Module::new_params(FLOWBITS_S_NAME, FLOWBITS_S_HELP, Some(FLOWBITS_S_PARAMS), false),
            op: FlowBitOp::Set, // cc:452
            bits: String::new(), // cc:453
            fbc: None, // cc:454 `FlowBitCheck* fbc = nullptr;`
        }
    }

    /// the 19a embedded-base read face.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:457-:464 `bool FlowbitsModule::begin(const char*, int,
    /// SnortConfig*) { delete fbc; fbc = nullptr; bits.clear(); op =
    /// FlowBitCheck::Op::SET; return true; }` — the reset face. The const
    /// char*/int/SnortConfig* args are UNNAMED (never-read).
    pub fn begin(&mut self, _name: &str, _num: i32) -> bool {
        self.fbc = None; // cc:459-:460 `delete fbc; fbc = nullptr;`
        self.bits.clear(); // cc:461 `bits.clear();`
        self.op = FlowBitOp::Set; // cc:462 `op = FlowBitCheck::Op::SET;`
        true // cc:463 `return true;`
    }

    /// cc:466-:475 `bool FlowbitsModule::set(const char*, Value& v,
    /// SnortConfig*) { if ( v.is("~op") ) op = static_cast<Op>(v.get_uint8());
    /// else if ( v.is("~bits") ) bits = v.get_string(); return true; }` —
    /// the param-bind write face. The const char* arg UNNAMED (never-read).
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        if v.is("~op") {
            // cc:468-:469 `op = static_cast<FlowBitCheck::Op>(v.get_uint8());`
            self.op = match v.get_uint8() {
                0 => FlowBitOp::Set,
                1 => FlowBitOp::Unset,
                2 => FlowBitOp::IsSet,
                3 => FlowBitOp::IsNotSet,
                4 => FlowBitOp::NoAlert,
                // the ground's static_cast is UB outside 0-4; the landed face
                // clamps to SET (the never-out-of-range seat).
                _ => FlowBitOp::Set,
            };
        } else if v.is("~bits") {
            // cc:471-:472 `bits = v.get_string();` — the get_string() &[u8]
            // bridge (the &str/byte-seat law).
            self.bits = String::from_utf8_lossy(v.get_string()).into_owned();
        }
        true // cc:474 `return true;`
    }

    /// cc:477-:487 `bool FlowbitsModule::end(const char*, int, SnortConfig*)
    /// { fbc = new FlowBitCheck(op); bool ok = true; if ( fbc->is_setter() or
    /// fbc->is_checker() ) ok = parse_flowbits(bits.c_str(), fbc); ok = ok and
    /// fbc->validate(); return ok; }` — the build face. The const char*/int/
    /// SnortConfig* args UNNAMED.
    pub fn end(&mut self, _name: &str, _num: i32) -> bool {
        // cc:479 `fbc = new FlowBitCheck(op);`
        self.fbc = Some(FlowBitCheck::new(self.op));
        let mut ok = true; // cc:480 `bool ok = true;`

        // cc:482-:483 `if ( fbc->is_setter() or fbc->is_checker() ) ok =
        // parse_flowbits(bits.c_str(), fbc);`
        if self.fbc.as_ref().unwrap().is_setter() || self.fbc.as_ref().unwrap().is_checker() {
            let bits = self.bits.clone();
            ok = parse_flowbits(&bits, self.fbc.as_mut().unwrap());
        }

        // cc:485 `ok = ok and fbc->validate();`
        ok = ok && self.fbc.as_ref().unwrap().validate();
        ok // cc:486 `return ok;`
    }

    /// cc:489-:494 `FlowBitCheck* FlowbitsModule::get_data() { FlowBitCheck*
    /// tmp = fbc; fbc = nullptr; return tmp; }` — the drain face (the tmp +
    /// null-out); the landed face rides the Option::take.
    pub fn get_data(&mut self) -> Option<FlowBitCheck> {
        self.fbc.take() // cc:491-:493 the tmp + null-out drain
    }
}

impl Default for FlowbitsModule {
    fn default() -> Self {
        FlowbitsModule::new()
    }
}

impl ModuleVirt for FlowbitsModule {
    /// cc:446-:447 `Usage get_usage() const override { return DETECT; }` —
    /// the DETECT usage face.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }

    /// cc:443-:444 `ProfileStats* get_profile() const override { return
    /// &flowbits_profile; }` — the ground returns a NON-NULL pointer to the
    /// cc:54 thread-local. ProfileStats has NO landed Rust owner (the profiler
    /// layer is data-free, 18a posture; the thread-local is NEVER forked), so
    /// the pointer face rides the landed bool seat (module.rs :218
    /// TRUE==non-null) as TRUE (the ip_proto :458 / rpc :540 / cvs :547
    /// posture).
    fn get_profile(&self) -> bool {
        true
    }
}

// ============================================================================
// cc:500-:526 `static Module* mod_ctor()` / `mod_dtor()` / `flowbits_ctor()`
// / `flowbits_dtor()` — the ctor/dtor faces.
// ============================================================================

/// cc:500-:503 `static Module* mod_ctor() { return new FlowbitsModule; }` —
/// the module ctor; rides the owned FlowbitsModule.
pub fn mod_ctor() -> FlowbitsModule {
    FlowbitsModule::new() // cc:502 `return new FlowbitsModule;`
}

/// cc:505-:509 `static void mod_dtor(Module* m) { FlowbitsModule* fb =
/// static_cast<FlowbitsModule*>(m); delete fb; }` — the delete face; rides
/// the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: FlowbitsModule) {}

/// cc:511-:521 `static IpsOption* flowbits_ctor(Module* p, IpsInfo& info) {
/// FlowbitsModule* m = ...; FlowBitCheck* fbc = m->get_data(); FlowBitsOption*
/// opt = new FlowBitsOption(fbc); if ( opt->is_checker() )
/// IpsOption::set_flowbits_check(info); return opt; }` — the option ctor.
/// The ground cc:514 `m->get_data()` drains the fbc seat; the cc:517-:518
/// `if ( opt->is_checker() ) IpsOption::set_flowbits_check(info);` leg rides
/// the landed OptTreeNode::set_flowbits_check (treenodes.rs :406-:408).
pub fn flowbits_ctor(m: &mut FlowbitsModule, info: &IpsInfo) -> FlowBitsOption {
    let fbc = m.get_data(); // cc:514 `FlowBitCheck* fbc = m->get_data();`
    let opt = FlowBitsOption::new(fbc.unwrap_or_else(|| FlowBitCheck::new(FlowBitOp::Set)));
    // cc:515 `FlowBitsOption* opt = new FlowBitsOption(fbc);`

    // cc:517-:518 `if ( opt->is_checker() ) IpsOption::set_flowbits_check(info);`
    if opt.is_checker() {
        info.otn.borrow_mut().set_flowbits_check();
    }

    opt // cc:520 `return opt;`
}

/// cc:523-:526 `static void flowbits_dtor(IpsOption* p) { delete p; }` — the
/// delete face; rides the record's dtor=true presence slot.
pub fn flowbits_dtor(_opt: FlowBitsOption) {}

// ============================================================================
// cc:528-:551 `static const IpsApi flowbits_api` — the record over the 19p
// seam. opt_type DETECTION (cc:542), max_per_rule/protos `0, 0,` (cc:543),
// features API_RESERVED (cc:535 — 0, NOT PLUGIN_SO_RELOAD), ctor+dtor TRUE
// (cc:548-:549).
// ============================================================================

/// cc:528-:551 the flowbits_api record — THE ONLY api whose features slot is
/// API_RESERVED (0), NOT PLUGIN_SO_RELOAD.
pub static FLOWBITS_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION, // cc:531 `PT_IPS_OPTION,` = 3
    size: IPSAPI_SIZEOF_IPS_API, // cc:532 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION, // cc:533 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0, // cc:534 `0,`
    features: API_RESERVED, // cc:535 `API_RESERVED,` = 0 (base_api.h :48)
    options: 0, // cc:536 `API_OPTIONS,` = 0 (codec.rs :433)
    name: FLOWBITS_S_NAME, // cc:537 `s_name,` = "flowbits"
    help: FLOWBITS_S_HELP, // cc:538 `s_help,`
    mod_ctor: true, // cc:539 `mod_ctor,`
    mod_dtor: true, // cc:540 `mod_dtor`
    opt_type: RuleOptType::OptTypeDetection as u32, // cc:542 `OPT_TYPE_DETECTION,` = 1
    max_per_rule: 0, // cc:543 `0,` — the ZERO seat
    protos: 0, // cc:543 `0,` — PROTO_BIT__NONE=0 (rtn_checks.rs :24)
    pinit: false, // cc:544-:547 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true, // cc:548 `flowbits_ctor,`
    dtor: true, // cc:549 `flowbits_dtor,`
    verify: false, // cc:550 `nullptr`
};

/// cc:553-:557 the `ips_flowbits[]` export — the 19p IpsApiTable face (the
/// slice length carries the ground's single entry + nullptr).
pub const FLOWBITS_API_TABLE: IpsApiTable = &[&FLOWBITS_API];