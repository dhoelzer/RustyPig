//! Row 56 parity twin — ground src/ips_options/ips_flowbits.cc (557 L, md5
//! df987f368c2473895211cbc5c73f859a, WITH the ground header
//! ips_flowbits.h exporting flowbits_setter / get_flowbits_dependencies /
//! flowbits_counts) ported to src/ips_options/ips_flowbits.rs. THIS is the
//! flowbits detection option — it sets, unsets and tests arbitrary boolean
//! flow bits, and it is the ONLY body of the fleet that carries a FILE-SCOPE
//! MUTABLE REGISTRY (the cc:52-:53 bit_keys + bit_map pair).
//!
//! The row's headline pin is the parse_flowbits walker (cc:369-:413): the '|'
//! (any-of, or_bits=true) leg, the '&' (all-of, or_bits=false) leg, the bare
//! single-bit leg, and the '|'+'&' conflict (cc:376-:380 → false). The eval
//! pins (r09-r13) prove the no-flow NoMatch gate (cc:236-:237), the SET lazy-
//! alloc + set leg (cc:276-:282), the UNSET clear leg (cc:247-:254), the
//! IS_SET / IS_NOT_SET checker legs (cc:256-:269), and the NO_ALERT leg
//! (cc:271-:272). The registry pin (r14) proves the get_bit interning (id =
//! insertion-order index, sets/checks bump) + flowbits_counts audit.
//!
//! The operator== pin (r06) proves the FULL compare (cc:211-:230 — the base
//! name gate + the ids-size/or_bits/type triple + the elementwise ids). The
//! hash pin (r07) proves the ids-window mix posture (cc:174-:209).
//!
//! Test-carrying convention: the landed body module carries ZERO in-module
//! tests; the semantics ride this twin (the ips_vba_data :22-:24 posture).
//! The bit_keys/bit_map thread-local registry is reset between cases via
//! flowbits_registry_reset().

use snort3::codecs::codec_module::C_USAGE_DETECT;
use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::codec::API_RESERVED;
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{EvalStatus, IpsOption, RuleOptType};
use snort3::framework::module::ModuleVirt;
use snort3::framework::parameter::Type as PtType;
use snort3::ips_options::ips_flowbits::{
    flowbits_ctor, flowbits_dtor, flowbits_registry_reset, flowbits_registry_sizes,
    flowbits_setter, flowbits_counts, get_bit, get_flowbits_dependencies, mod_ctor, mod_dtor,
    parse_flowbits, FlowBitCheck, FlowBitsEvalReadFace, FlowbitsModule, FlowBitsOption, FlowBitOp,
    FLOWBITS_API, FLOWBITS_API_TABLE, FLOWBITS_S_HELP, FLOWBITS_S_NAME, FLOWBITS_S_PARAMS,
};
use snort3::helpers::bitop::BitOp;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn SRC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}

fn ground(rel: &str) -> String {
    std::fs::read_to_string(format!("{}/{rel}", SRC())).expect("ground face unreadable")
}

// ---- the ground body provenance (content pins) ----

#[test]
fn r01_ground_body_provenance() {
    let fb = ground("ips_options/ips_flowbits.cc");

    // the name + help identity (cc:40, cc:430-:431)
    assert!(fb.contains("#define s_name \"flowbits\""));
    assert!(fb.contains("rule option to set and test arbitrary boolean flags"));

    // the FlowBit registry entry + the FILE-SCOPE registry (cc:42-:53)
    assert!(fb.contains("struct FlowBit"));
    assert!(fb.contains("uint16_t id = 65535;"));
    assert!(fb.contains("static std::vector<std::string> bit_keys;"));
    assert!(fb.contains("static std::unordered_map<std::string, FlowBit> bit_map;"));

    // the FlowBitCheck config seat + Op enum (cc:60-:79)
    assert!(fb.contains("struct FlowBitCheck"));
    assert!(fb.contains("enum Op { SET, UNSET, IS_SET, IS_NOT_SET, NO_ALERT };"));
    assert!(fb.contains("std::vector<uint16_t> ids;"));
    assert!(fb.contains("uint16_t max = 0;"));
    assert!(fb.contains("bool or_bits = false;"));

    // the s_params table (cc:419-:428): ~op PT_ENUM + ~bits PT_STRING + PT_MAX
    assert!(fb.contains("static const Parameter s_params[]"));
    assert!(fb.contains("{ \"~op\", Parameter::PT_ENUM,"));
    assert!(fb.contains("set | unset | isset | isnotset | noalert"));
    assert!(fb.contains("{ \"~bits\", Parameter::PT_STRING,"));
    assert!(fb.contains("bit [|bit]* or bit [&bit]*"));
    assert!(fb.contains("{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }"));

    // the THREE exported faces (the ground header ips_flowbits.h)
    assert!(fb.contains("flowbits_setter"));
    assert!(fb.contains("get_flowbits_dependencies"));
    assert!(fb.contains("flowbits_counts"));

    // the '|'+'&' conflict ParseError leg (cc:376-:380)
    assert!(fb.contains("'|' and '&' are used together"));
}

#[test]
fn r02_landed_name_help_identity() {
    assert_eq!(FLOWBITS_S_NAME, "flowbits");
    assert_eq!(FLOWBITS_S_HELP, "rule option to set and test arbitrary boolean flags");
}

#[test]
fn r03_landed_s_params() {
    // cc:421-:427 ~op PT_ENUM + ~bits PT_STRING + PT_MAX sentinel
    assert_eq!(FLOWBITS_S_PARAMS.len(), 3);
    assert_eq!(FLOWBITS_S_PARAMS[0].name, Some("~op"));
    assert_eq!(FLOWBITS_S_PARAMS[0].ptype, PtType::PtEnum);
    assert_eq!(FLOWBITS_S_PARAMS[1].name, Some("~bits"));
    assert_eq!(FLOWBITS_S_PARAMS[1].ptype, PtType::PtString);
    assert_eq!(FLOWBITS_S_PARAMS[2].name, None);
    assert_eq!(FLOWBITS_S_PARAMS[2].ptype, PtType::PtMax);
}

#[test]
fn r04_landed_flowbits_module_ctor() {
    // cc:436 Module(s_name, s_help, s_params); cc:452-:454 members default
    let m = FlowbitsModule::new();
    assert_eq!(m.base().get_name(), Some(FLOWBITS_S_NAME));
    assert_eq!(m.base().get_help(), Some(FLOWBITS_S_HELP));
    assert_eq!(m.op, FlowBitOp::Set); // cc:452 op = SET
    assert!(m.bits.is_empty()); // cc:453 bits = ""
    assert!(m.fbc.is_none()); // cc:454 fbc = nullptr
}

#[test]
fn r05_landed_flowbits_module_usage_profile() {
    // cc:446-:447 DETECT usage; cc:443-:444 non-null profile (bool seat)
    let m = FlowbitsModule::new();
    assert_eq!(m.get_usage(), C_USAGE_DETECT);
    assert!(m.get_profile());
}

#[test]
fn r06_landed_operator_eq_full_compare() {
    // cc:211-:230 — the FULL compare (base name gate + triple + elementwise)
    let cfg_a = FlowBitCheck {
        ids: vec![1, 2, 3],
        max: 3,
        or_bits: true,
        r#type: FlowBitOp::Set,
    };
    let opt_a = FlowBitsOption::new(cfg_a.clone());

    // not equal across names (cc:213-:214)
    let other_base = IpsOption::new("not_flowbits", snort3::framework::ips_option::OptionType::Other);
    assert!(!opt_a.option_eq(&other_base, &cfg_a));

    // equal for identical config (cc:229)
    assert!(opt_a.option_eq(opt_a.base(), &cfg_a));

    // not equal for different ids (cc:225-:226)
    let cfg_b = FlowBitCheck {
        ids: vec![1, 2, 4],
        max: 4,
        or_bits: true,
        r#type: FlowBitOp::Set,
    };
    assert!(!opt_a.option_eq(opt_a.base(), &cfg_b));

    // not equal for different or_bits (cc:218-:221)
    let cfg_c = FlowBitCheck {
        ids: vec![1, 2, 3],
        max: 3,
        or_bits: false,
        r#type: FlowBitOp::Set,
    };
    assert!(!opt_a.option_eq(opt_a.base(), &cfg_c));

    // not equal for different type (cc:218-:221)
    let cfg_d = FlowBitCheck {
        ids: vec![1, 2, 3],
        max: 3,
        or_bits: true,
        r#type: FlowBitOp::Unset,
    };
    assert!(!opt_a.option_eq(opt_a.base(), &cfg_d));
}

#[test]
fn r07_landed_hash_ids_window() {
    // cc:174-:209 — a=or_bits?1:0, b=type, c=IpsOption::hash(); mix + the
    // ids window loop + the j==1/j==2 tails + finalize → return c
    let cfg = FlowBitCheck {
        ids: vec![1, 2, 3, 4],
        max: 4,
        or_bits: true,
        r#type: FlowBitOp::Set,
    };
    let opt = FlowBitsOption::new(cfg);
    let h = opt.hash();
    // deterministic
    assert_eq!(h, opt.hash());
    // the mix folds the ids into the seat (differs from base-only hash)
    assert_ne!(h, opt.base().hash());

    // the j==0 tail (empty ids) — a=1, b=0, c=base → mix+finalize
    let opt_empty = FlowBitsOption::new(FlowBitCheck {
        ids: vec![],
        max: 0,
        or_bits: true,
        r#type: FlowBitOp::Set,
    });
    assert_eq!(opt_empty.hash(), opt_empty.hash());
    assert_ne!(opt_empty.hash(), opt_empty.base().hash());
}

#[test]
fn r08_landed_eval_no_flow_returns_nomatch() {
    // cc:236-:237 — the no-flow gate
    let opt = FlowBitsOption::new(FlowBitCheck {
        ids: vec![1],
        max: 1,
        or_bits: false,
        r#type: FlowBitOp::Set,
    });
    let mut c = Cursor::default();
    let mut face = FlowBitsEvalReadFace {
        has_flow: false,
        bitop: None,
    };
    assert_eq!(opt.eval(&mut c, &mut face), EvalStatus::NoMatch);
}

#[test]
fn r09_landed_eval_set_lazy_alloc_sets_bit() {
    // cc:276-:282 — SET lazy-allocs the BitOp (cc:277) then sets each id
    // (cc:279-:280) → MATCH
    let opt = FlowBitsOption::new(FlowBitCheck {
        ids: vec![3, 7],
        max: 7,
        or_bits: false,
        r#type: FlowBitOp::Set,
    });
    let mut c = Cursor::default();
    let mut face = FlowBitsEvalReadFace {
        has_flow: true,
        bitop: None, // cc:277 lazy-allocs
    };
    assert_eq!(opt.eval(&mut c, &mut face), EvalStatus::Match);
    // the lazy-alloc'd BitOp now carries both bits
    let bitop = face.bitop.as_ref().unwrap();
    assert!(bitop.is_set(3));
    assert!(bitop.is_set(7));
}

#[test]
fn r10_landed_eval_unset_clears_bits() {
    // cc:247-:254 — UNSET clears each id then returns MATCH; no-bitop → MATCH
    let opt = FlowBitsOption::new(FlowBitCheck {
        ids: vec![3, 7],
        max: 7,
        or_bits: false,
        r#type: FlowBitOp::Unset,
    });
    let mut c = Cursor::default();

    // no-bitop leg (cc:248-:249)
    let mut face_none = FlowBitsEvalReadFace {
        has_flow: true,
        bitop: None,
    };
    assert_eq!(opt.eval(&mut c, &mut face_none), EvalStatus::Match);

    // clear leg (cc:251-:252)
    let mut bo = Box::new(BitOp::new(8));
    bo.set(3);
    bo.set(7);
    let mut face = FlowBitsEvalReadFace {
        has_flow: true,
        bitop: Some(bo),
    };
    assert_eq!(opt.eval(&mut c, &mut face), EvalStatus::Match);
    let bitop = face.bitop.as_ref().unwrap();
    assert!(!bitop.is_set(3));
    assert!(!bitop.is_set(7));
}

#[test]
fn r11_landed_eval_is_set_checker() {
    // cc:256-:263 — IS_SET: no-bitop → FAILED_BIT; is_set → MATCH; else FAILED_BIT
    let opt = FlowBitsOption::new(FlowBitCheck {
        ids: vec![3],
        max: 3,
        or_bits: false,
        r#type: FlowBitOp::IsSet,
    });
    let mut c = Cursor::default();

    // no-bitop leg (cc:257-:258)
    let mut face_none = FlowBitsEvalReadFace {
        has_flow: true,
        bitop: None,
    };
    assert_eq!(opt.eval(&mut c, &mut face_none), EvalStatus::FailedBit);

    // bit set → MATCH (cc:260-:261)
    let mut bo = Box::new(BitOp::new(4));
    bo.set(3);
    let mut face_set = FlowBitsEvalReadFace {
        has_flow: true,
        bitop: Some(bo),
    };
    assert_eq!(opt.eval(&mut c, &mut face_set), EvalStatus::Match);

    // bit clear → FAILED_BIT (cc:263)
    let mut face_clear = FlowBitsEvalReadFace {
        has_flow: true,
        bitop: Some(Box::new(BitOp::new(4))),
    };
    assert_eq!(opt.eval(&mut c, &mut face_clear), EvalStatus::FailedBit);
}

#[test]
fn r12_landed_eval_is_not_set_checker() {
    // cc:265-:269 — IS_NOT_SET: no-bitop OR !is_set → MATCH; else FAILED_BIT
    let opt = FlowBitsOption::new(FlowBitCheck {
        ids: vec![3],
        max: 3,
        or_bits: false,
        r#type: FlowBitOp::IsNotSet,
    });
    let mut c = Cursor::default();

    // no-bitop leg (cc:266-:267)
    let mut face_none = FlowBitsEvalReadFace {
        has_flow: true,
        bitop: None,
    };
    assert_eq!(opt.eval(&mut c, &mut face_none), EvalStatus::Match);

    // bit clear → MATCH (cc:266-:267)
    let mut face_clear = FlowBitsEvalReadFace {
        has_flow: true,
        bitop: Some(Box::new(BitOp::new(4))),
    };
    assert_eq!(opt.eval(&mut c, &mut face_clear), EvalStatus::Match);

    // bit set → FAILED_BIT (cc:269)
    let mut bo = Box::new(BitOp::new(4));
    bo.set(3);
    let mut face_set = FlowBitsEvalReadFace {
        has_flow: true,
        bitop: Some(bo),
    };
    assert_eq!(opt.eval(&mut c, &mut face_set), EvalStatus::FailedBit);
}

#[test]
fn r13_landed_eval_no_alert() {
    // cc:271-:272 — NO_ALERT returns NO_ALERT
    let opt = FlowBitsOption::new(FlowBitCheck {
        ids: vec![],
        max: 0,
        or_bits: false,
        r#type: FlowBitOp::NoAlert,
    });
    let mut c = Cursor::default();
    let mut face = FlowBitsEvalReadFace {
        has_flow: true,
        bitop: None,
    };
    assert_eq!(opt.eval(&mut c, &mut face), EvalStatus::NoAlert);
}

#[test]
fn r14_landed_registry_interning_and_counts() {
    // cc:349-:367 get_bit + cc:322-:343 flowbits_counts
    flowbits_registry_reset();

    // a setter check interns "alpha" as id 0 and bumps sets
    let mut chk_set = FlowBitCheck::new(FlowBitOp::Set);
    let id0 = get_bit("alpha", &chk_set);
    assert_eq!(id0, 0);
    chk_set.add(id0);

    // a checker check interns "beta" as id 1 and bumps checks
    let mut chk_get = FlowBitCheck::new(FlowBitOp::IsSet);
    let id1 = get_bit("beta", &chk_get);
    assert_eq!(id1, 1);
    chk_get.add(id1);

    // re-interning "alpha" as a checker bumps its checks (cc:363-:364)
    let id0_again = get_bit("alpha", &chk_get);
    assert_eq!(id0_again, 0);

    // the registry sizes are (bit_keys.len()=2, bit_map.len()=2)
    let (keys, map) = flowbits_registry_sizes();
    assert_eq!(keys, 2);
    assert_eq!(map, 2);

    // flowbits_counts: "alpha" has sets>0 AND checks>0 (interned once as set,
    // once as check) → neither unchecked nor unset; "beta" has checks>0 and
    // sets==0 → unset++. total = bit_map.size() = 2.
    let (total, unchecked, unset) = flowbits_counts();
    assert_eq!(total, 2);
    assert_eq!(unchecked, 0);
    assert_eq!(unset, 1); // "beta" checked-not-set

    flowbits_registry_reset();
}

#[test]
fn r15_landed_parse_flowbits_pipe_and() {
    // cc:369-:413 — the '|' (or, or_bits=true) leg
    flowbits_registry_reset();
    let mut chk = FlowBitCheck::new(FlowBitOp::IsSet);
    assert!(parse_flowbits("a|b|c", &mut chk));
    assert!(chk.or_bits); // cc:391 or_bits = true
    assert_eq!(chk.ids.len(), 3);
    assert_eq!(chk.max, 2); // the ids are 0,1,2 → max=2

    // the '&' (and, or_bits=false) leg
    flowbits_registry_reset();
    let mut chk2 = FlowBitCheck::new(FlowBitOp::IsSet);
    assert!(parse_flowbits("x&y", &mut chk2));
    assert!(!chk2.or_bits); // cc:405 or_bits = false
    assert_eq!(chk2.ids.len(), 2);

    // the bare single-bit leg
    flowbits_registry_reset();
    let mut chk3 = FlowBitCheck::new(FlowBitOp::IsSet);
    assert!(parse_flowbits("solo", &mut chk3));
    assert_eq!(chk3.ids.len(), 1);

    // the '|'+'&' conflict → false (cc:376-:380)
    flowbits_registry_reset();
    let mut chk4 = FlowBitCheck::new(FlowBitOp::IsSet);
    assert!(!parse_flowbits("a|b&c", &mut chk4));

    flowbits_registry_reset();
}

#[test]
fn r16_landed_flowbit_validate_gates() {
    // cc:88-:130 — the per-op validate gates
    // SET: !or_bits && !ids.empty() → true
    let c = FlowBitCheck {
        ids: vec![1],
        max: 1,
        or_bits: false,
        r#type: FlowBitOp::Set,
    };
    assert!(c.validate());

    // SET with or_bits → false (cc:96 ParseError leg, un-landed)
    let c = FlowBitCheck {
        ids: vec![1],
        max: 1,
        or_bits: true,
        r#type: FlowBitOp::Set,
    };
    assert!(!c.validate());

    // NO_ALERT: ids.empty() → true
    let c = FlowBitCheck {
        ids: vec![],
        max: 0,
        or_bits: false,
        r#type: FlowBitOp::NoAlert,
    };
    assert!(c.validate());

    // NO_ALERT with ids → false (cc:126 ParseError leg)
    let c = FlowBitCheck {
        ids: vec![1],
        max: 1,
        or_bits: false,
        r#type: FlowBitOp::NoAlert,
    };
    assert!(!c.validate());
}

#[test]
fn r17_landed_flowbits_module_set_end_cycle() {
    // cc:466-:487 — set(~op) + set(~bits) + end builds the fbc
    flowbits_registry_reset();
    let mut m = FlowbitsModule::new();

    // begin resets (cc:457-:464) — UFCS (the 19r trait-dispatch law: the
    // ModuleVirt::set &self default would otherwise shadow the inherent face)
    assert!(FlowbitsModule::begin(&mut m, "flowbits", 0));
    assert_eq!(m.op, FlowBitOp::Set);
    assert!(m.bits.is_empty());
    assert!(m.fbc.is_none());

    // the ~op param binds the op (cc:468-:469). The enum value rides
    // Value::from_u64 + set_param (the target-twin precedent).
    let param = &FLOWBITS_S_PARAMS[0];
    let mut v = snort3::framework::value::Value::from_u64(FlowBitOp::IsSet as u64);
    v.set_param(param);
    assert!(FlowbitsModule::set(&mut m, "flowbits", &mut v));
    assert_eq!(m.op, FlowBitOp::IsSet);

    // the ~bits param binds the bits (cc:471-:472)
    let param2 = &FLOWBITS_S_PARAMS[1];
    let mut v2 = snort3::framework::value::Value::from_str("bit1&bit2");
    v2.set_param(param2);
    assert!(FlowbitsModule::set(&mut m, "flowbits", &mut v2));
    assert_eq!(m.bits, "bit1&bit2");

    // end builds the fbc (cc:477-:487) — is_checker → parse_flowbits + validate
    assert!(FlowbitsModule::end(&mut m, "flowbits", 0));
    assert!(m.fbc.is_some());
    let fbc = m.fbc.as_ref().unwrap();
    assert_eq!(fbc.ids.len(), 2);
    assert!(!fbc.or_bits);

    // get_data drains the fbc (cc:489-:494)
    let drained = m.get_data();
    assert!(drained.is_some());
    assert!(m.fbc.is_none());

    flowbits_registry_reset();
}

#[test]
fn r18_landed_export_faces_and_api_record() {
    // cc:310-:320 flowbits_setter + get_flowbits_dependencies; cc:528-:551 the
    // record; cc:553-:557 the export table
    flowbits_registry_reset();

    // flowbits_setter (cc:310-:314) — a SET config is a setter
    let opt_set = FlowBitsOption::new(FlowBitCheck {
        ids: vec![1],
        max: 1,
        or_bits: false,
        r#type: FlowBitOp::Set,
    });
    assert!(flowbits_setter(&opt_set));

    // a checker config is NOT a setter
    let opt_chk = FlowBitsOption::new(FlowBitCheck {
        ids: vec![1],
        max: 1,
        or_bits: false,
        r#type: FlowBitOp::IsSet,
    });
    assert!(!flowbits_setter(&opt_chk));

    // get_flowbits_dependencies (cc:316-:320) — the id->name leg reads the registry
    let mut chk = FlowBitCheck::new(FlowBitOp::Set);
    let id = get_bit("depbit", &chk);
    chk.add(id);
    let opt_dep = FlowBitsOption::new(chk);
    let mut bits = Vec::new();
    let set = get_flowbits_dependencies(&opt_dep, &mut bits);
    assert!(set); // is_setter
    assert_eq!(bits.len(), 1);
    assert_eq!(bits[0], "depbit");

    // the record (cc:528-:551) — DETECTION opt_type, ZERO max_per_rule/protos,
    // API_RESERVED features, ctor+dtor true
    assert_eq!(FLOWBITS_API.name, FLOWBITS_S_NAME);
    assert_eq!(FLOWBITS_API.help, FLOWBITS_S_HELP);
    assert_eq!(FLOWBITS_API.opt_type, RuleOptType::OptTypeDetection as u32);
    assert_eq!(FLOWBITS_API.max_per_rule, 0); // cc:543 the ZERO seat
    assert_eq!(FLOWBITS_API.protos, 0); // cc:543 PROTO_BIT__NONE
    assert_eq!(FLOWBITS_API.features, API_RESERVED); // cc:535 API_RESERVED (NOT PLUGIN_SO_RELOAD)
    assert!(FLOWBITS_API.ctor && FLOWBITS_API.dtor);
    assert!(FLOWBITS_API.mod_ctor && FLOWBITS_API.mod_dtor);

    // the export table (cc:553-:557)
    assert_eq!(FLOWBITS_API_TABLE.len(), 1);
    assert!(std::ptr::eq(FLOWBITS_API_TABLE[0], &FLOWBITS_API));

    flowbits_registry_reset();
}

#[test]
fn r19_ctor_faces_and_drain() {
    // cc:500-:526 the ctor/dtor faces + the cc:514 get_data drain
    flowbits_registry_reset();
    let mut m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(FLOWBITS_S_NAME));

    // build a fbc seat, then flowbits_ctor drains it (cc:514) + the
    // is_checker → set_flowbits_check leg (cc:517-:518)
    m.op = FlowBitOp::IsSet;
    let param = &FLOWBITS_S_PARAMS[1];
    let mut v = snort3::framework::value::Value::from_str("ctorbit");
    v.set_param(param);
    FlowbitsModule::set(&mut m, "flowbits", &mut v);
    assert!(FlowbitsModule::end(&mut m, "flowbits", 0));

    let otn: OtnHandle = std::rc::Rc::new(std::cell::RefCell::new(OptTreeNode::new()));
    let info = IpsInfo::new(otn.clone(), None);
    let opt = flowbits_ctor(&mut m, &info);
    assert_eq!(opt.base().get_name(), FLOWBITS_S_NAME);
    // the is_checker → set_flowbits_check leg fired (treenodes.rs :406-:408)
    assert!(otn.borrow().checks_flowbits());

    mod_dtor(m);
    flowbits_dtor(opt);
    flowbits_registry_reset();
}