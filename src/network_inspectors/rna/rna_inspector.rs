// rna — registration face ported from
// network_inspectors/rna/rna_inspector.cc
// (385 L / 12560 B, md5 798d58270586a65a5221e2c65a34cf30, read-only re-measured)
//
// FACES LANDED (task 11 — registration face ONLY):
//   - cc:318-:344 `static const InspectApi rna_inspector_api = {...};` as
//     the RNA_INSPECTOR_API record: fn-pointer slots become presence
//     bools, `sizeof(InspectApi)` stays the 152 probe pin, the null faces
//     ride None/""/false (the registration-only law). NOTE the ground
//     record DOES carry `const` (unlike extractor's non-const record).
//   - cc:292-:315 the six cc-side fn pointers (rna_mod_ctor, rna_mod_dtor,
//     rna_inspector_pinit, rna_inspector_pterm, rna_inspector_ctor,
//     rna_inspector_dtor) — their seats ride as presence bools / absent
//     module slots (R3). NOTE rna is the ONE inspector whose pinit/pterm
//     seats are NON-NULL (cc:336-:337) — it registers global init/cleanup
//     (RNAFlow::init(), the HostCacheMac alloc) where every other
//     inspector leaves them nullptr.
//   - cc:346-:355 `const BaseApi* nin_rna[] = { &rna_inspector_api.base,
//     nullptr };` (the non-BUILDING_SO arm) as 'static storage
//     (NIN_RNA_STORAGE) + the load face (nin_rna_api_refs()) — a
//     2-element array WITH the nullptr terminator, unlike reputation's
//     bare pointer.
//   - rna_name.h:24-:25 the RNA_NAME/RNA_HELP macros — landed HERE because
//     no rna module file carries them yet (rna_module.rs is a stub); the
//     ground macro names are RNA_NAME/RNA_HELP, kept per house convention.
//
// WRINKLE vs the other inspectors (distinct from every wired nin so far):
//   - cc:332 `IT_CONTROL` — NOT IT_PASSIVE (the ground inspector-type
//     ordinal 5; InspectorType::Control in the port).
//   - cc:333 `PROTO_BIT__ETH` — NOT ANY_IP / ANY_TYPE (0x000800; the
//     link-layer bit).
//
// DEFERRED (task 11 law): the rna BODY (the fingerprints, RNAFlow, the
// logger stack) is NOT ported here; this file is the registration face
// only.

// Imports for the registration record (the extractor.rs template).
use crate::file_api::file_inspect::{
    API_OPTIONS, INSAPI_VERSION, PROBE_SIZEOF_INSPECT_API, PT_INSPECTOR, InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType, PLUGIN_SO_RELOAD};
use crate::framework::decode_data::PROTO_BIT__ETH;
use crate::framework::inspector::InspectorType;

// Imports for the C50 conf-file parser (cc:189-240 `RnaInspector::load_rna_conf`).
use crate::framework::reload_survivor_subscriptions::warning_message;
use crate::utils::cfmt::Arg;
use std::fs;

use super::rna_config::{RnaConfig, RnaModuleConfig};

// ============================================================================
// Name/help constants — ground rna_name.h:24-:25 (no rna module file
// carries them yet, so the registration face file owns them)
// ============================================================================

/// rna_name.h:24 `#define RNA_NAME "rna"`.
pub const RNA_NAME: &str = "rna";
/// rna_name.h:25 `#define RNA_HELP "Real-time network awareness and OS fingerprinting (experimental)"`.
pub const RNA_HELP: &str = "Real-time network awareness and OS fingerprinting (experimental)";

// ============================================================================
// Task 11 — the rna_inspector_api registration record + record->BaseApi
// bridge + 'static nin storage + load face (ground rna_inspector.cc:318-:355;
// the extractor.rs template)
// ============================================================================

/// cc:318-:344 — `static const InspectApi rna_inspector_api = { ... };` as
/// the landed 20-field data record: fn-pointer slots become presence bools,
/// `sizeof(InspectApi)` stays the 152 probe pin, the null faces ride
/// None/""/false (the registration-only law). NOTE the ground record DOES
/// carry `const` (cc:318) — unlike extractor's non-const record. NOTE
/// features rides PLUGIN_SO_RELOAD (cc:325, 0x1). NOTE proto_bits rides
/// PROTO_BIT__ETH (cc:333) — ETH (0x000800), NOT ANY_IP. NOTE itype rides
/// IT_CONTROL (cc:332, InspectorType::Control ordinal 5) — NOT IT_PASSIVE.
/// NOTE pinit/pterm ARE non-null (cc:336 rna_inspector_pinit + cc:337
/// rna_inspector_pterm) — rna is the ONE inspector that registers global
/// init/cleanup. The ctor/dtor seats ride true (cc:340 rna_inspector_ctor +
/// cc:341 rna_inspector_dtor NON-NULL); the remaining fn-pointer seats
/// (cc:334 buffers, cc:335 service, cc:338-:339 tinit/tterm, cc:342-:343
/// ssn/reset) are nullptr -> false. The `mod_ctor`/`mod_dtor` module slots
/// (cc:329-:330; fns at cc:292-:296) carry no Rust counterpart (R3) —
/// documented, absent (the file_inspect.rs:484 law).
pub const RNA_INSPECTOR_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR, // cc:321
    size: PROBE_SIZEOF_INSPECT_API, // cc:322 sizeof(InspectApi) -> 152 probe pin
    api_version: INSAPI_VERSION, // cc:323
    version: 0, // cc:324
    features: PLUGIN_SO_RELOAD, // cc:325 (PLUGIN_SO_RELOAD = 0x1; NOT API_RESERVED)
    options: API_OPTIONS, // cc:326
    name: RNA_NAME, // cc:327 ("rna", rna_name.h:24)
    help: RNA_HELP, // cc:328 (rna_name.h:25 — "Real-time network awareness and OS fingerprinting (experimental)")
    itype: InspectorType::Control as u32, // cc:332 IT_CONTROL (ordinal 5 — NOT IT_PASSIVE)
    proto_bits: PROTO_BIT__ETH, // cc:333 (decode_data.rs:54; ETH 0x000800 — NOT ANY_IP)
    buffers: None, // cc:334 nullptr
    service: "", // cc:335 nullptr -> ""
    pinit: true, // cc:336 rna_inspector_pinit (NON-NULL — global init; unique to rna)
    pterm: true, // cc:337 rna_inspector_pterm (NON-NULL — global cleanup; unique to rna)
    tinit: false, // cc:338 nullptr (pre-config tinit)
    tterm: false, // cc:339 nullptr (pre-config tterm)
    ctor: true, // cc:340 rna_inspector_ctor (NON-NULL fn pointer)
    dtor: true, // cc:341 rna_inspector_dtor (NON-NULL fn pointer)
    ssn: false, // cc:342 nullptr
    reset: false, // cc:343 nullptr
};

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86; the
/// record's base prefix by construction of the C struct — ground
/// rna_inspector_api base seat, cc:320-:331). Slot map: plugin_type=PT_INSPECTOR
/// (cc:321), size=the 152 probe pin (cc:322, never Rust size_of),
/// api_version=INSAPI_VERSION (cc:323), version (cc:324),
/// features=PLUGIN_SO_RELOAD (cc:325), name=RNA_NAME (cc:327),
/// help=RNA_HELP (cc:328). options: the ground seat
/// `const char* options` (base_api.h:81) fed from API_OPTIONS (cc:326, a
/// 0 constant); the Rust record stores it as u32 (file_inspect.rs:492
/// `pub options: u32`), so the head face maps it to None — the load walk
/// never dereferences the C string (register_plugin plugin_manager.rs
/// reads name/type only).
pub const fn inspector_record_to_base_api(r: &InspectApiRecord) -> BaseApi {
    BaseApi {
        plugin_type: PlugType::PtInspector,
        size: r.size as u32,
        api_version: r.api_version,
        version: r.version,
        features: r.features,
        options: None, // cc:326 API_OPTIONS=0 -> None (see doc above)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// cc:346-:355 `const BaseApi* nin_rna[] = { &rna_inspector_api.base, nullptr };`
/// as 'static storage: PluginManager stores the api pointer long-term
/// (plugin_manager.rs:962 `api as *const BaseApi as *const c_void` into
/// the plug map), so the load face must point at 'static storage, not a
/// call-local Vec (a stack Vec would dangle in the map). ONE real entry
/// (the cc:352 head); the cc:353 nullptr terminator rides the slice length.
static NIN_RNA_STORAGE: [BaseApi; 1] = [inspector_record_to_base_api(&RNA_INSPECTOR_API)];

/// The load face: `&[&BaseApi]` — the single cc:352 `&rna_inspector_api.base`
/// head. The ground nin_rna is a 2-element array WITH a nullptr
/// terminator (cc:353), but the port's load_plugins takes a slice, so the
/// terminator rides the slice length (the 19p posture).
static NIN_RNA_REFS: [&'static BaseApi; 1] = [&NIN_RNA_STORAGE[0]];

/// cc:346-:355 nin_rna as the loader consumes it —
/// network_inspectors.cc:65 the `PluginManager::load_plugins(nin_rna);`
/// leg. ONE real head; the cc:353 nullptr terminator rides the slice length
/// (the 19p posture).
pub fn nin_rna_api_refs() -> &'static [&'static BaseApi] {
    &NIN_RNA_REFS
}

// ============================================================================
// C50 — cc:189-240 `void RnaInspector::load_rna_conf()` (the conf-file
// parser). Registration face above is UNTOUCHED; this section ADDS the
// parser body only.
//
// OWNERSHIP FOLD (CITED-DEV): the port has NO RnaInspector struct yet (the
// registration face never established one — task 11 law), so the member-fn
// ground shape (h:65 `void load_rna_conf();` over the h:66-67 member seats
// `RnaModuleConfig* mod_conf` / `RnaConfig* rna_conf`) folds to the FREE fn
// `load_rna_conf(Option<&RnaModuleConfig>) -> RnaConfig`. Inventing a struct
// lifecycle the registration face never established is out of scope; the
// parser LOGIC is what this unit ports. The ground `delete rna_conf;
// rna_conf = new RnaConfig;` (cc:191-193) folds to returning a FRESH
// RnaConfig per call (the NSDMI defaults ride rna_config.rs Default, C46) —
// the caller (a future RnaInspector port) owns the seat and replaces it, the
// same replace law the raw pointer carried.
//
// `mod_conf` NULL leg (CITED-DEV): ground h:66 starts the seat nullptr and
// cc:195 `if (!mod_conf) return;` guards it (ctor cc:75 assigns
// `mod->get_config()`, which may be null — cc:77-80 handles the null branch).
// The fold is `Option<&RnaModuleConfig>`: None == the cc:195 early return
// (defaults preserved), Some(&m) == the parsed path. A bare
// `&RnaModuleConfig` would DROP the cc:195 leg; Option keeps it.
//
// FILE-READ FOLD (CITED-DEV): ground ifstream + getline (cc:198-200 open,
// cc:204-237 loop) folds
// to `fs::read_to_string` + `split('\n')`. `split('\n')` — NOT `lines()` —
// is the faithful getline twin:
//   * getline keeps a trailing '\r' in the line on CRLF files; `lines()`
//     STRIPS it. For token purposes both agree (istringstream >> treats '\r'
//     as whitespace — isspace), but a line that is exactly "\r" warns in
//     ground (non-empty, no tokens) and would NOT warn under `lines()` (it
//     yields ""). `split('\n')` reproduces ground exactly.
//   * the getline PHANTOM line: ground's `while (in_stream)` re-check makes
//     one extra getline iteration after the last real line (cc:204/206-208:
//     getline fails, line stays empty, ++line_num still runs) which the
//     cc:209 empty-check skips — for EVERY input, trailing newline or not.
//     `split('\n')` yields the matching trailing "" element for a
//     newline-terminated file ("" -> [""], "a\n" -> ["a", ""], "\n\n\n" ->
//     ["","","",""] == ground's iteration counts); a no-trailing-newline
//     file gives one fewer element ("a" -> ["a"]) but the missing element IS
//     the phantom — since phantom lines are always empty and never warn,
//     observable behavior (field values + warning line_nums) is identical.
//   * cc:198-200 open failure (missing file, OR the h:37 default EMPTY
//     rna_conf_path — ifstream("") fails to open) folds to the read error
//     arm: defaults preserved, no warning. `fs::read_to_string("")` errors
//     the same way.
// cc:239 `in_stream.close();` has no Rust seat — drop closes the read
// implicitly (read_to_string already consumed the whole file); documented
// as a no-op fold.
//
// STOI FOLD (CITED-DEV — see `stoi_prefix` below): ground `stoi`
// (cc:226/228/230/232/234) parses an optional sign + digit PREFIX (trailing
// junk ignored: "42abc" -> 42) into a 32-bit int, and THROWS
// std::invalid_argument (no digits) / std::out_of_range (value outside int)
// — uncaught here (ctor cc:76 calls load_rna_conf with no handler), i.e.
// ground TERMINATES on those inputs. The port is non-panicking (the house
// token-scan law bars panicking macros and bare unwrap/expect calls), so the
// fold is:
//   * no numeric prefix, or value outside the int seat -> the assignment is
//     SKIPPED (NSDMI default kept — the closest non-panicking analog of
//     "died on this line"; the field keeps whatever a prior line set).
//   * in-int-range value -> `v as u32` / `v as u16`, the SAME well-defined
//     two's-complement truncating conversion the C++ ground performs
//     (int -> uint32_t / uint16_t is modulo-2^N, NOT UB; e.g. ground
//     "-1" -> 4294967295 / 65535 and "70000" -> 4464 land identically).
// The BannerGrab leg (cc:235) is a pure string compare (!= "0"), no parse.
// ============================================================================

/// The cc:226/228/230/232/234 `stoi(config_value)` fold, returning the value
/// ONLY when it fits the ground 32-bit `int` seat; `None` marks the inputs
/// where ground stoi would THROW (std::invalid_argument: no sign/digit
/// prefix; std::out_of_range: magnitude beyond int) — the port then skips
/// the assignment and keeps the NSDMI default (module-docs STOI FOLD,
/// CITED-DEV: ground terminates there; the no-panic law forbids the throw).
///
/// Prefix semantics match stoi exactly: optional '+'/'-', then digits; the
/// first non-digit ENDS the parse (stoi("42abc") == 42). Tokens arrive
/// pre-split (cc:215 `>>`), so no leading-whitespace skip is needed.
fn stoi_prefix(token: &str) -> Option<i32> {
    let bytes = token.as_bytes();
    let mut i = 0;
    let mut neg = false;
    if bytes.first() == Some(&b'+') || bytes.first() == Some(&b'-') {
        neg = bytes[0] == b'-';
        i = 1;
    }
    let start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return None; // stoi: std::invalid_argument (no digits)
    }
    let digits = token.get(start..i)?;
    // >10 digits can never fit the int seat (i32::MAX = 2147483647); <=10
    // digits always fit u64, so the mag parse cannot itself overflow.
    if i - start > 10 {
        return None; // stoi: std::out_of_range
    }
    let mag: u64 = digits.parse().ok()?;
    // stoi bounds: the value must fit the int seat — positive up to
    // i32::MAX, negative down to i32::MIN (i.e. magnitude up to 2^31).
    let limit = if neg { (i32::MAX as u64) + 1 } else { i32::MAX as u64 };
    if mag > limit {
        return None; // stoi: std::out_of_range
    }
    let v: i64 = if neg { -(mag as i64) } else { mag as i64 };
    i32::try_from(v).ok()
}

/// cc:189-240 `void RnaInspector::load_rna_conf()` — the conf-file parser.
/// See the section header above for the ownership / file-read / stoi folds.
pub fn load_rna_conf(mod_conf: Option<&RnaModuleConfig>) -> RnaConfig {
    // cc:191-193 `if (rna_conf) delete rna_conf; rna_conf = new RnaConfig;
    // // initialize with defaults` — a FRESH RnaConfig per call (the
    // rna_config.rs Default mirrors the ground NSDMI, C46).
    let mut conf = RnaConfig::new();

    // cc:195-196 `if (!mod_conf) return;` — the null module seat keeps
    // defaults (h:66 the seat starts nullptr; ctor cc:75 may assign null).
    let mod_conf = match mod_conf {
        Some(m) => m,
        None => return conf,
    };

    // cc:198-200 `ifstream in_stream(mod_conf->rna_conf_path);
    // if (!in_stream) return;` — open failure (missing file, or the h:37
    // default EMPTY path) keeps defaults, no warning (module-docs
    // FILE-READ FOLD).
    let content = match fs::read_to_string(&mod_conf.rna_conf_path) {
        Ok(c) => c,
        Err(_) => return conf,
    };

    // cc:204-237 the line loop. `split('\n')` is the faithful getline twin
    // (module-docs FILE-READ FOLD: phantom-trailing-element + '\r' parity).
    let mut line_num: u32 = 0; // cc:202 `uint32_t line_num = 0;`
    for line in content.split('\n') {
        line_num += 1; // cc:208 `++line_num;` (runs even on the getline phantom)
        // cc:209-210 `if (line.empty() or line.front() == '#') continue;`
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // cc:215-217 the `istringstream line_stream(line);
        // line_stream >> config_type >> config_key >> config_value;` triple:
        // exactly 3 whitespace-delimited tokens, rest of line ignored; a
        // line with FEWER than 3 tokens leaves the missing ones EMPTY (the
        // cc:218 empty-check then warns). split_whitespace().take(3) padded
        // to the 3-slot array reproduces this (tokens never contain
        // whitespace, matching the >> extraction).
        let mut toks = ["", "", ""];
        for (slot, t) in toks.iter_mut().zip(line.split_whitespace().take(3)) {
            *slot = t;
        }
        let (config_type, config_key, config_value) = (toks[0], toks[1], toks[2]);

        // cc:218-222 the empty-item warning leg. Ground format
        // "RNA: Empty configuration items at line %u from %s\n" with
        // line_num (uint32_t -> cfmt Arg::U; the bare %u reads the low 32
        // bits, cfmt.rs mask_u) and rna_conf_path.c_str() (Arg::S). Routed
        // through the C48 bridge (reload_survivor_subscriptions.rs:803
        // warning_message — the same cfmt core LogEngine::warning_message
        // drives; the C48 cite is rna_fingerprint_smb.rs:66/:247).
        if config_type.is_empty() || config_key.is_empty() || config_value.is_empty() {
            warning_message(
                "RNA: Empty configuration items at line %u from %s\n",
                &[
                    Arg::U(line_num as u64),
                    Arg::S(Some(mod_conf.rna_conf_path.as_str().into())),
                ],
            );
            continue;
        }

        // cc:225-236 the dispatch chain (the (type, key) pairs are mutually
        // exclusive, so the if/else-if order is observably irrelevant; kept
        // chain-shaped for faithfulness). The stoi legs fold through
        // `stoi_prefix` (module-docs STOI FOLD): a None (ground-throw
        // input) skips the assignment, keeping the current field value.
        if config_type == "pnd" && config_key == "UpdateTimeout" {
            // cc:225-226 `rna_conf->update_timeout = stoi(config_value);`
            // (uint32_t seat: the int -> uint32_t conversion is modulo 2^32;
            // `as` reproduces it exactly, negatives included).
            if let Some(v) = stoi_prefix(config_value) {
                conf.update_timeout = v as u32;
            }
        } else if config_type == "config" && config_key == "MaxHostClientApps" {
            // cc:227-228 `rna_conf->max_host_client_apps = stoi(config_value);`
            // (uint16_t seat: int -> uint16_t is modulo 2^16; `as` truncates
            // identically — CITED-DEV narrowing, see STOI FOLD).
            if let Some(v) = stoi_prefix(config_value) {
                conf.max_host_client_apps = v as u16;
            }
        } else if config_type == "config" && config_key == "MaxPayloads" {
            // cc:229-230 `rna_conf->max_payloads = stoi(config_value);`
            if let Some(v) = stoi_prefix(config_value) {
                conf.max_payloads = v as u16;
            }
        } else if config_type == "config" && config_key == "MaxHostServices" {
            // cc:231-232 `rna_conf->max_host_services = stoi(config_value);`
            if let Some(v) = stoi_prefix(config_value) {
                conf.max_host_services = v as u16;
            }
        } else if config_type == "config" && config_key == "MaxHostServiceInfo" {
            // cc:233-234 `rna_conf->max_host_service_info = stoi(config_value);`
            if let Some(v) = stoi_prefix(config_value) {
                conf.max_host_service_info = v as u16;
            }
        } else if config_type == "protoid" && config_key == "BannerGrab"
            && config_value != "0"
        {
            // cc:235-236 `... and config_value != "0") rna_conf->enable_banner_grab = true;`
            // — PURE string compare, no parse; the leg only ever SETS true
            // (no else: "BannerGrab 1" then "BannerGrab 0" leaves it true,
            // exactly as ground).
            conf.enable_banner_grab = true;
        }
        // (no trailing else: any other (type, key) pair is a silent no-op,
        // matching the cc:225-236 chain.)
    }

    // cc:239 `in_stream.close();` — no Rust seat; read_to_string already
    // consumed and closed the read (module-docs FILE-READ FOLD).
    conf
}