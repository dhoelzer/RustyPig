//! ips_options.rs — row 21c of the ips_options fleet campaign: the
//! port of the ground src/ips_options/ips_options.cc (162 L, md5
//! 5a1f547d4cafd7183ea6c4b60ff49f87) + its single-declaration header
//! src/ips_options/ips_options.h (26 L). This is the SIXTIETH body of the
//! 61-file / 60-body fleet — the 60th and LAST body, and the FIRST body of
//! the campaign that is NOT an IpsApi option record: it is the plugin-loading
//! REGISTRY (the BaseApi class, one of the "2 other" bodies in the 44-remain
//! breakdown). The census that settles the 61-files / 60-bodies framing:
//! 61 .cc files, EXACTLY 59 define an IpsApi record, and EXACTLY TWO do not
//! — ips_options.cc (this registry, landed HERE) and sd_credit_card.cc
//! (EXCLUDED by the campaign, 136 L). So the registry IS the 60th body, not
//! an excluded file.
//!
//! SHAPE. The ground has NO IpsApi record, NO Module and NO Option class —
//! only (a) a block of `extern const BaseApi* ips_<stem>[];` declarations
//! (cc:31-:36 the six UNCONDITIONAL registrees, cc:39-:88 the 50 under
//! STATIC_IPS_OPTIONS, cc:91-:92 the two under HAVE_HYPERSCAN) and (b) the
//! `void load_ips_options()` body (cc:96-:162) that calls
//! `PluginManager::load_plugins(ips_<stem>)` once per declared table, in the
//! ground's own order, across the three #ifdef bands. The header (ips_options.h
//! :23) declares ONLY `void load_ips_options();`.
//!
//! THE WALK. The ground's only runtime work is PluginManager::load_plugins
//! (plugin_manager.cc :602-:606), which calls the static load_apis(lp)
//! (plugin_manager.cc :284-:303): a `while (*api)` loop over the null-
//! terminated `const BaseApi**` calling register_plugin(*api, handle, file,
//! reload) per entry. The port carries NO PluginManager and NO register_plugin
//! sink (the 18c CodecTable posture, codec.rs :470 — "the PluginManager walk
//! is not in this row" — and every landed body repeats the same cite). So the
//! registry lands as a PURE-DATA walk surface: an ordered list of the landed
//! `IpsApiTable`s the load ladder would feed, in the ground's own order, and
//! the load_plugins / register_plugin legs ride as CITES (no port sink to
//! call). The 17 landed bodies' tables are the walk's content; the 4
//! unconditional registrees whose bodies are NOT yet landed (ips_flowbits,
//! ips_pcre, ips_replace, ips_so, ips_vba_data — five, see the cite note) ride
//! as NAME cites only, exactly as the ground declares them extern.
//!
//! DIVERGENCES (cite-never-carry, the 19p IpsApiTable posture):
//!   (1) FIRST body of the fleet with NO IpsApi record — the registry class.
//!   (2) The extern band (cc:31-:93) folds to an ordered `&'static str` list
//!       of the registry stem names; the `const BaseApi*` pointer shape rides
//!       the landed IpsApiTable slice (the trailing nullptr terminator rides
//!       the slice length, ips_option.rs :668-:671, the 18c CodecTable
//!       posture codec.rs :470).
//!   (3) PluginManager::load_plugins (plugin_manager.cc :602-:606) and
//!       register_plugin (:227-:282) have NO landed port sink — the walk
//!       surface is the data; the call legs are cites (the 18c posture).
//!   (4) The three #ifdef bands (STATIC_IPS_OPTIONS cc:105-:160,
//!       HAVE_HYPERSCAN cc:156-:159) ride as the ground's own band structure:
//!       the unconditional six, the static band, the hyperscan sub-band.
//!
//! AUTHOR (cc:18): Russ Combs <rucombs@cisco.com>.
//!
//! GROUND CITE MAP (ips_options.cc unless noted):
//!   cc:18   author line
//!   cc:20-:22  HAVE_CONFIG_H band (the only preproc face in the .cc head)
//!   cc:24   #include "ips_options.h"
//!   cc:26   #include "managers/plugin_manager.h"
//!   cc:31-:36  the six UNCONDITIONAL extern registrees (with the ground's
//!              trailing comments: perf stats / flowbits_setter / FIXIT-L
//!              parser / SFDAQ::can_replace / SO manager / FIXIT-L trace)
//!   cc:38   #ifdef STATIC_IPS_OPTIONS
//!   cc:39-:88  the 50 static-band extern registrees (alphabetical by stem)
//!   cc:90   #ifdef HAVE_HYPERSCAN
//!   cc:91-:92  ips_regex / ips_sd_pattern
//!   cc:93-:94  #endif / #endif
//!   cc:96   void load_ips_options()
//!   cc:97-:102  the six unconditional load_plugins calls
//!   cc:105  #ifdef STATIC_IPS_OPTIONS
//!   cc:106-:155  the 50 static-band load_plugins calls
//!   cc:156  #ifdef HAVE_HYPERSCAN
//!   cc:157-:158  ips_regex / ips_sd_pattern load_plugins
//!   cc:159-:160  #endif / #endif
//!   ips_options.h :23  `void load_ips_options();` (the ONLY decl)
//!   plugin_manager.cc :284-:303 load_apis (the while(*api) walk)
//!   plugin_manager.cc :602-:606 load_plugins(const BaseApi**) -> load_apis
//!   plugin_manager.cc :227-:282 register_plugin (the type/size/version/
//!              compatible_builds guard ladder — cite legs, no port sink)
//!   codec.rs :470  the 18c CodecTable posture ("the PluginManager walk is
//!              not in this row")
//!   ips_option.rs :668-:671  IpsApiTable type + the 19p nullptr-rides-slice
//!              deviation

use crate::framework::ips_option::IpsApiTable;
use crate::ips_options::ips_classtype::IPS_CLASSTYPE_API_TABLE;
use crate::ips_options::ips_detection_filter::IPS_DETECTION_FILTER_API_TABLE;
use crate::ips_options::ips_enable::IPS_ENABLE_API_TABLE;
use crate::ips_options::ips_file_data::IPS_FILE_DATA_API_TABLE;
use crate::ips_options::ips_gid::IPS_GID_API_TABLE;
use crate::ips_options::ips_js_data::IPS_JS_DATA_API_TABLE;
use crate::ips_options::ips_msg::IPS_MSG_API_TABLE;
use crate::ips_options::ips_metadata::IPS_METADATA_API_TABLE;
use crate::ips_options::ips_pkt_data::IPS_PKT_DATA_API_TABLE;
use crate::ips_options::ips_priority::IPS_PRIORITY_API_TABLE;
use crate::ips_options::ips_reference::IPS_REFERENCE_API_TABLE;
use crate::ips_options::ips_rem::IPS_REM_API_TABLE;
use crate::ips_options::ips_rev::IPS_REV_API_TABLE;
use crate::ips_options::ips_service::IPS_SERVICE_API_TABLE;
use crate::ips_options::ips_sid::IPS_SID_API_TABLE;
use crate::ips_options::ips_soid::IPS_SOID_API_TABLE;
use crate::ips_options::ips_target::IPS_TARGET_API_TABLE;

/// The ground's `load_ips_options()` entry (ips_options.h :23, cc:96-:162).
///
/// The ground calls `PluginManager::load_plugins(ips_<stem>)` once per
/// declared table across three #ifdef bands. The port has NO PluginManager
/// sink (the 18c CodecTable posture, codec.rs :470), so this face lands the
/// WALK SURFACE: the ordered list of the LANDED bodies' IpsApiTables in the
/// ground's own order. The call legs (load_plugins / register_plugin,
/// plugin_manager.cc :602-:606 / :227-:282) ride as cites — there is no port
/// sink to invoke, exactly as the 18c posture states ("the PluginManager walk
/// is not in this row").
///
/// Returns the static-band content: the 17 landed bodies' tables (the ground's
/// STATIC_IPS_OPTIONS cc:106-:155 ladder, restricted to the bodies landed so
/// far). The six unconditional registrees (cc:97-:102) whose bodies are not
/// all landed ride NAME cites in UNCONDITIONAL_STEMS (see below); the landed
/// detection_filter table is included here because its body HAS landed (20d).
pub fn load_ips_options() -> Vec<IpsApiTable> {
    // The ground's STATIC_IPS_OPTIONS band (cc:106-:155), in the ground's own
    // order, restricted to the 17 landed bodies. The 50-name static band is
    // enumerated in STATIC_STEMS; this list is the LANDED subset.
    vec![
        IPS_DETECTION_FILTER_API_TABLE, // cc:98 ips_detection_filter (unconditional band, landed 20d)
        IPS_CLASSTYPE_API_TABLE,        // cc:116 ips_classtype
        IPS_ENABLE_API_TABLE,           // cc:119 ips_enable
        IPS_FILE_DATA_API_TABLE,        // cc:120 ips_file_data (21b)
        IPS_GID_API_TABLE,              // cc:127 ips_gid
        IPS_JS_DATA_API_TABLE,          // cc:137 ips_js_data
        IPS_METADATA_API_TABLE,         // cc:138 ips_metadata
        IPS_MSG_API_TABLE,              // cc:139 ips_msg
        IPS_PKT_DATA_API_TABLE,         // cc:140 ips_pkt_data
        IPS_PRIORITY_API_TABLE,         // cc:141 ips_priority
        IPS_REFERENCE_API_TABLE,        // cc:143 ips_reference
        IPS_REM_API_TABLE,              // cc:144 ips_rem
        IPS_REV_API_TABLE,              // cc:145 ips_rev
        IPS_SERVICE_API_TABLE,          // cc:148 ips_service
        IPS_SID_API_TABLE,              // cc:149 ips_sid
        IPS_SOID_API_TABLE,             // cc:150 ips_soid
        IPS_TARGET_API_TABLE,           // cc:151 ips_target
    ]
}

/// The six UNCONDITIONAL registrees the ground declares extern (cc:31-:36) and
/// loads first (cc:97-:102), in the ground's own order, with the ground's
/// trailing comments. These are NAME cites — the bodies are not all landed
/// (only ips_detection_filter has, at 20d), so the tables ride as names.
/// The ground comments are preserved verbatim (the cc:31-:36 comment faces).
pub const UNCONDITIONAL_STEMS: &[(&str, &str)] = &[
    ("ips_detection_filter", "perf stats"),                          // cc:31
    ("ips_flowbits", "public methods like flowbits_setter"),         // cc:32
    ("ips_pcre", "FIXIT-L called directly from parser"),             // cc:33
    ("ips_replace", "needs snort::SFDAQ::can_replace"),              // cc:34
    ("ips_so", "needs SO manager"),                                  // cc:35
    ("ips_vba_data", "FIXIT-L some trace dependency"),               // cc:36
];

/// The 50 static-band registrees the ground declares extern under
/// STATIC_IPS_OPTIONS (cc:39-:88) and loads (cc:106-:155), in the ground's own
/// alphabetical-by-stem order. NAME cites (the bodies land with their own
/// rows). The ground band is cc:39-:88.
pub const STATIC_STEMS: &[&str] = &[
    "ips_ack",        // cc:39
    "ips_base64",     // cc:40
    "ips_ber_data",   // cc:41
    "ips_ber_skip",   // cc:42
    "ips_bufferlen",  // cc:43
    "ips_byte_extract", // cc:44
    "ips_byte_jump",  // cc:45
    "ips_byte_math",  // cc:46
    "ips_byte_test",  // cc:47
    "ips_classtype",  // cc:48
    "ips_content",    // cc:49
    "ips_cvs",        // cc:50
    "ips_dsize",      // cc:51
    "ips_enable",     // cc:52
    "ips_file_data",  // cc:53
    "ips_file_meta",  // cc:54
    "ips_file_type",  // cc:55
    "ips_flags",      // cc:56
    "ips_flow",       // cc:57
    "ips_fragbits",   // cc:58
    "ips_fragoffset", // cc:59
    "ips_gid",        // cc:60
    "ips_hash",       // cc:61
    "ips_icmp_id",    // cc:62
    "ips_icmp_seq",   // cc:63
    "ips_icode",      // cc:64
    "ips_id",         // cc:65
    "ips_ipopts",     // cc:66
    "ips_ip_proto",   // cc:67
    "ips_isdataat",   // cc:68
    "ips_itype",      // cc:69
    "ips_js_data",    // cc:70
    "ips_metadata",   // cc:71
    "ips_msg",        // cc:72
    "ips_pkt_data",   // cc:73
    "ips_priority",   // cc:74
    "ips_raw_data",   // cc:75
    "ips_reference",  // cc:76
    "ips_rem",        // cc:77
    "ips_rev",        // cc:78
    "ips_rpc",        // cc:79
    "ips_seq",        // cc:80
    "ips_service",    // cc:81
    "ips_sid",        // cc:82
    "ips_soid",       // cc:83
    "ips_target",     // cc:84
    "ips_tag",        // cc:85
    "ips_tos",        // cc:86
    "ips_ttl",        // cc:87
    "ips_window",     // cc:88
];

/// The two HAVE_HYPERSCAN sub-band registrees (cc:91-:92 extern, cc:157-:158
/// load), NAME cites. The hyperscan bodies are not landed (the hyperscan-
/// dependent parts are excluded by design, PORTING_PLAN row "remaining
/// helpers").
pub const HYPERSCAN_STEMS: &[&str] = &[
    "ips_regex",      // cc:91
    "ips_sd_pattern", // cc:92
];

#[cfg(test)]
mod tests {
    // zero in-module tests — the row ships its OWN twin (the fleet convention)
}