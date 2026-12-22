//! `parser/cmd_line` — the command-line driver (row 21).
//!
//! Ground: `/opt/data/snort3-src/src/parser/cmd_line.cc` (174 L, md5
//! `921c7804db05a4f14cbae2cce5a4a11c`) + `cmd_line.h` (31 L, md5
//! `f5948e7a0140f6ec6938d31beb2f0d98`). The header exposes EXACTLY ONE
//! face — `snort::SnortConfig* parse_cmd_line(int argc, char* argv[])` —
//! and this module is its Rust landing: the two-pass ArgList walk, the
//! `MEDq` special gate, the `set_arg` type switch, `check_flags`, and the
//! terminal `FatalError` leg, driving the landed 137-leg `SnortModule::set`
//! ladder (`main/snort_module.rs`) over the landed `ArgList`
//! (`parser/arg_list.rs`).
//!
//! Deviations (ground-faithful where possible, cited otherwise):
//! - D1 (return face): ground returns a raw `SnortConfig*`. The crate's
//!   `SnortConfig` carries NO `Trough` and its `daq_config` is an
//!   `Option<Box<..>>`, while the landed set-ladder drives a
//!   `SnortConfigMirror` (which owns `trough` + `daq_config`). The driver
//!   therefore returns the `SnortConfigMirror` — the record the ladder
//!   actually writes — and hands back `None` on the ground's `FatalError`
//!   exit leg. The `-q -c` end-to-end parity assertions ride this mirror.
//! - D2 (`Parameter::help`): the Rust `Parameter` has NO `help` field, so
//!   ground's `ParseError("usage: %s %s", key, p->help)` (`cmd_line.cc:130`)
//!   drops its second argument (the help text is never landed). The
//!   "usage: %s" prefix is kept verbatim; the help arg is omitted.
//! - D3 (`Parameter::validate`): `Parameter::validate` is NOT landed
//!   (`parameter.cc:558` ground). `set_arg`'s `if ( ok && p->validate(v) )`
//!   gate is reduced to `ok` — every well-formed option validates. Cited.
//! - D4 (parse-error counter): ground `ParseError` increments a global and
//!   `get_parse_errors()` reads-then-resets. The driver routes through the
//!   landed `LogEngine::parse_error` (increments `parse_errors`) and
//!   `LogEngine::get_parse_errors` (destructive read), the 1:1 mirror.
//! - D5 (`daq_config` seeding): the ground ctor `snort_config.cc:186` news
//!   an `SFDAQConfig`. The mirror's `#[derive(Default)]` leaves it `None`;
//!   the driver seeds `Some(SFDAQConfig::default())` so the `-i`
//!   `add_input` leg is observable (the ctor seat the mirror header cites
//!   as unported).
//! - D6 (`strtod`): the crate has no `strtod` face; `set_arg`'s numeric
//!   legs use a driver-local `f64` parse mirroring the C endptr contract
//!   (`!*end` => fully consumed).

use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;
use crate::main::snort_configp::LOG_DUMP;
use crate::main::snort_module::{
    SnortConfigMirror, SnortModule, S_PARAMS, LOGGING_FLAG__VERBOSE, RUN_FLAG__INLINE,
    RUN_FLAG__INLINE_TEST, RUN_FLAG__READ,
};
use crate::packet_io::sfdaq_config::SFDAQConfig;
use crate::utils::cfmt::Arg;

/// The driver's result face (deviation D1). `Some` = the populated
/// mirror; `None` = the ground's terminal `FatalError` leg fired
/// (`cmd_line.cc:169-171`), i.e. the C process would `exit(1)`.
pub struct CmdLineResult {
    /// the config record the landed set-ladder wrote.
    pub mirror: SnortConfigMirror,
    /// the number of argv tokens consumed across both passes
    /// (ground's `unsigned c`, `cmd_line.cc:143`).
    pub count: u32,
    /// true iff the terminal `FatalError` leg fired (parse errors present).
    pub fatal: bool,
}

/// Ground `is_special` (`cmd_line.cc:105-108`):
/// `return ( strlen(key) == 1 && strchr("MEDq", *key) );`
/// The special set is `M`, `E`, `D`, `q` — so `-q` lands in PASS 1.
fn is_special(key: &[u8]) -> bool {
    key.len() == 1 && matches!(key[0], b'M' | b'E' | b'D' | b'q')
}

/// Ground `set_arg` (`cmd_line.cc:60-101`) — the per-option type switch.
/// Returns true iff the value was accepted AND the module ladder consumed
/// it. Deviations D2/D3 cited at the call site.
fn set_arg(
    m: &mut SnortModule,
    p: &'static Parameter,
    key: &str,
    val: &str,
    sc: &mut SnortConfigMirror,
    w: &mut crate::main::snort_module::NullWorld,
) -> bool {
    // ground `Value v(key);` — the Rust `Value` has no char*-ctor face;
    // `from_str(key)` is the landed nearest (string-typed + origin bound).
    let mut v = Value::from_str(key);

    let ok: bool = match p.ptype {
        PtType::PtImplied => {
            // `if ( *val ) ok = false; else v.set(true);`
            if !val.is_empty() {
                false
            } else {
                v.set_bool(true);
                true
            }
        }
        PtType::PtInt | PtType::PtPort | PtType::PtReal => {
            // `strtod(val, &end); if ( !*end ) v.set(d); else ok = false;`
            match strtod(val) {
                Some(d) => {
                    v.set_double(d);
                    true
                }
                None => false,
            }
        }
        _ => {
            // `default: v.set(val);`
            v.set_str(val);
            true
        }
    };

    // ground: `if ( ok && p->validate(v) ) { v.set(p); if ( m->set(...) )
    // return true; }` — deviation D3: `validate` is not landed, the gate
    // reduces to `ok`. The param MUST be bound (`set_param`) so the
    // ladder's `v.is(opt)` gate (`value.rs:181`) matches.
    if ok {
        v.set_param(p);
        return m.set(&mut v, sc, w);
    }
    false
}

/// Ground `set` (`cmd_line.cc:110-132`) — the two-pass gate + key
/// normalization + the `find_param` lookup + the error legs.
fn set(
    sm: &mut SnortModule,
    key: &[u8],
    val: &[u8],
    sc: &mut SnortConfigMirror,
    w: &mut crate::main::snort_module::NullWorld,
    all: bool,
) {
    // `if ( !all == !is_special(key) ) return;`
    if !all == !is_special(key) {
        return;
    }

    // key normalization: `string k = "-"; if (strlen(key) > 1) k += "-";
    // k += key;`
    let key_str = String::from_utf8_lossy(key).into_owned();
    let k = if key_str.len() > 1 {
        format!("--{key_str}")
    } else {
        format!("-{key_str}")
    };
    let val_str = String::from_utf8_lossy(val).into_owned();

    // `const Parameter* p = Parameter::find(sm->get_parameters(), key);`
    // The landed `find_param` takes `&[&Parameter]`; build the ref view of
    // the `'static` `S_PARAMS` table (Parameter is Copy).
    let refs: Vec<&'static Parameter> = S_PARAMS.iter().collect();
    let p = Parameter::find_param(&refs, &k);

    let p = match p {
        None => {
            // `ParseError("unknown option %s %s", key, val);`
            sc.log
                .parse_error("unknown option %s %s", &[Arg::S(Some(k.into())), Arg::S(Some(val_str.into()))]);
            return;
        }
        Some(p) => p,
    };

    if !set_arg(sm, p, &k, &val_str, sc, w) {
        // `ParseError("can't set %s %s", key, val);` + the usage leg
        // (deviation D2: `p->help` is never landed, second arg omitted).
        sc.log
            .parse_error("can't set %s %s", &[Arg::S(Some(k.clone().into())), Arg::S(Some(val_str.into()))]);
        sc.log
            .parse_error("usage: %s", &[Arg::S(Some(k.into()))]);
    }
}

/// Ground `check_flags` (`cmd_line.cc:42-56`) — the two cross-flag error
/// legs, verbatim error strings (incl. the trailing space before `\n`).
fn check_flags(sc: &mut SnortConfigMirror) {
    if (sc.run_flags & RUN_FLAG__INLINE) != 0 && (sc.run_flags & RUN_FLAG__INLINE_TEST) != 0 {
        sc.log.parse_error(
            "Cannot use inline adapter mode and inline test mode together. \n",
            &[],
        );
    }

    // ground reads the static `Trough::get_loop_count()`; the Rust `Trough`
    // is a caller-owned instance (the mirror's `trough` field).
    if sc.trough.get_loop_count() != 0 && (sc.run_flags & RUN_FLAG__READ) == 0 {
        sc.log.parse_error(
            "--pcap-loop can only be used in combination with pcaps on the command line.\n",
            &[],
        );
    }
}

/// A `strtod` mirror (`cmd_line.cc:82`): parse the longest numeric prefix;
/// `Some` iff the WHOLE string was consumed (C `!*end`). Accepts an
/// optional sign, digits, a single fractional part, and an exponent.
fn strtod(val: &str) -> Option<f64> {
    let b = val.as_bytes();
    let mut i = 0usize;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let int_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let mut digits = i - int_start;
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        digits += i - frac_start;
    }
    if digits == 0 {
        return None;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        let save = i;
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            i = save; // no exponent digits: not part of the number
        }
    }
    if i != b.len() {
        return None; // C `!*end` failed — trailing garbage
    }
    val.parse::<f64>().ok()
}

/// DEV-032: expand bundled short options ("-vde" -> ["-v", "-d", "-e"]).
/// Conventional Unix CLI behavior (getopt), NOT ground snort3 (which rejects
/// "-vde" as an unknown option). Pre-pass in parse_cmd_line; ArgList itself
/// remains ground-faithful.
fn expand_bundled_shorts(argv: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, s) in argv.iter().enumerate() {
        if i == 0 {
            // argv[0] is the program name; pass through.
            out.push(s.to_string());
            continue;
        }
        let bytes = s.as_bytes();
        // Only expand single-dash tokens with length > 2 (e.g., "-vde").
        // Skip "--" (exact), "-" (bare), and "--long" (double-dash).
        if bytes.len() > 2 && bytes[0] == b'-' && bytes[1] != b'-' {
            // Check if ALL chars after the dash are single-char options.
            // Heuristic: if the token is all alphabetic (no digits, no '='),
            // treat it as a bundled short-option cluster.
            let chars = &bytes[1..];
            let all_alpha = chars.iter().all(|&c| c.is_ascii_alphabetic());
            if all_alpha {
                // Expand: "-vde" -> "-v", "-d", "-e"
                for &c in chars {
                    out.push(format!("-{}", c as char));
                }
                continue;
            }
        }
        // Pass through unchanged.
        out.push(s.to_string());
    }
    out
}

/// Ground `parse_cmd_line` (`cmd_line.cc:136-173`) — THE public face of
/// `cmd_line.h`. Two-pass ArgList walk (special `MEDq` first, then the
/// rest), `help_usage` on an empty argv, `check_flags` after a successful
/// `end`, and the terminal `FatalError` leg.
///
/// `argv` INCLUDES `argv[0]` (the program name), matching the C contract;
/// `ArgList` skips index 0. Returns `None` iff the fatal leg fired.
pub fn parse_cmd_line(argv: &[&str], w: &mut crate::main::snort_module::NullWorld) -> Option<CmdLineResult> {
    // DEV-032: expand bundled short options before parsing.
    let expanded = expand_bundled_shorts(argv);
    let argv_refs: Vec<&str> = expanded.iter().map(|s| s.as_str()).collect();

    // `SnortConfig* sc = new SnortConfig;` + deviation D5 (seed the
    // `daq_config` the ground ctor news).
    let mut sc = SnortConfigMirror::default();
    if sc.daq_config.is_none() {
        sc.daq_config = Some(SFDAQConfig::default());
    }

    // `Module* sm = PluginManager::get_module("snort");` — the landed
    // SnortModule is the "snort" module (S_NAME).
    let mut sm = SnortModule::new();

    // `ArgList al(argc, argv);` + `unsigned c = 0;`
    let mut al = crate::parser::arg_list::ArgList::new(&argv_refs);
    let mut c: u32 = 0;

    // `sm->begin("snort", 0, sc);`
    sm.begin(crate::main::snort_module::S_NAME, 0);

    // PASS 1 — special options first (`all = false`).
    while let Some((key, val)) = al.get_arg() {
        set(&mut sm, &key, &val, &mut sc, w, false);
        c += 1;
    }

    // `al.reset();`
    al.reset();

    // PASS 2 — the rest (`all = true`).
    while let Some((key, val)) = al.get_arg() {
        set(&mut sm, &key, &val, &mut sc, w, true);
        c += 1;
    }

    if c == 0 {
        // `help_usage(sc, argv[0]);` — the landed `help.rs` face. `_sc` is
        // unused there, so a default real config satisfies the signature.
        let sc0 = crate::main::snort_configp::SnortConfig::default();
        let mut hw = crate::main::help::NullHelpWorld;
        let _lines = crate::main::help::help_usage(&sc0, argv_refs.first().copied().unwrap_or(""), &mut hw);
    } else if sm.end("", 0, &mut sc) {
        // `sm->end(nullptr, 0, sc)` — the landed `end` takes (&str, i32,
        // &mut mirror); the C nullptr fqn rides the empty-string face.
        check_flags(&mut sc);
    }

    // FIX (-v display parity): `-v` alone is log verbosity only (ground
    // snort_module.cc :861-:862 `enable_log_verbose`; NONE of -v/-d/-e
    // ever set the packet-display main hook — ground analyzer.cc :220
    // calls `snort_ignore` by default), so `snort -i lo -v -d -e`
    // captured silently. User-expected behavior: `-v` implies the `-L
    // dump` packet display. Post-parse leg (order-independent: runs
    // AFTER both argv passes, so `-L` anywhere beats the auto-enable):
    // when VERBOSE fired and no explicit `-L` log mode (and no `-A`
    // alert mode — the bin leg at src/bin/snort.rs :155 gates alert
    // replay on an empty log_mode, so stamping here would steal the
    // DetectionEngineInspect face), stamp the mirror log_mode to LOG_DUMP.
    // The existing bin replay leg (src/bin/snort.rs :138-:146) then rides
    // the landed `SnortConfig::set_log_mode` (snort_configp.rs :2344),
    // which maps dump->codecs and installs the SnortLog main hook — the
    // exact -L dump display path.
    if (sc.log.logging_flags & LOGGING_FLAG__VERBOSE) != 0
        && sc.log_mode.is_empty()
        && sc.alert_mode.is_empty()
    {
        sc.log_mode = LOG_DUMP.to_string();
    }

    // `if ( int k = get_parse_errors() ) FatalError("see prior %d errors\n", k);`
    let k = sc.log.get_parse_errors();
    if k != 0 {
        // The C FatalError exits the process; the Rust face records the
        // fatal and hands back `None` (deviation D1).
        sc.log
            .fatal_error("see prior %d errors\n", &[Arg::I(k as i64)]);
        return None;
    }

    Some(CmdLineResult { mirror: sc, count: c, fatal: false })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_special_set_is_medq() {
        assert!(is_special(b"M"));
        assert!(is_special(b"E"));
        assert!(is_special(b"D"));
        assert!(is_special(b"q"));
        assert!(!is_special(b"Q"));
        assert!(!is_special(b""));
        assert!(!is_special(b"qq"));
        assert!(!is_special(b"-c"));
    }

    #[test]
    fn strtod_endptr_contract() {
        assert_eq!(strtod("12"), Some(12.0));
        assert_eq!(strtod("-3.5"), Some(-3.5));
        assert_eq!(strtod("1e3"), Some(1000.0));
        assert_eq!(strtod("12abc"), None); // trailing garbage
        assert_eq!(strtod(""), None);
        assert_eq!(strtod("abc"), None);
    }
}