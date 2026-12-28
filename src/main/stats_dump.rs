// stats_dump.rs — the log_stats.cc / output_text.cc / stats.cc twin (Tier 1 item 1).
//
// GROUND CITES (all read-only at /opt/data/snort3-src):
//   - log/log_stats.cc:
//       #define STATS_SEPARATOR 50 dashes;  LogSeparator/LogText/LogLabel/LogValue/
//       LogCount/LogStat/CalcPct exactly as ported below.
//   - utils/stats.cc:
//       add_packet_section   (:~140-190)  "Packet Statistics" + daq group + codec group
//       add_module_section   (:~240-280)  "Module Statistics"
//       add_summary_section  (:~290-320)  "Summary Statistics" + timing group
//       timing_stats         (:99-136)    runtime / seconds / pkts/sec
//       collect_stats_snapshot (:356-364) order: packet -> module -> dynamic -> summary
//   - utils/stats/output_text.cc:
//       FIRST_COLUMN_WIDTH=25, COUNTER_VALUE_WIDTH=12, PERCENT_VALUE_WIDTH=7,
//       PERCENT_PRECISION=3; render_counter/render_group zero-suppression
//       (`if (value || include_zeros)` — output_text.cc :190-204).
//   - protocols/packet_manager.cc:64-73  stat_names = {"total","other","discards","depth_exceeded"}
//       :952-972 get_display_stats: rows = stat_names then per registered codec.
//   - managers/codec_manager.cc:133-145 get_codec(keyword) walks s_protocols[1..].
//
// DEV-015 (codec row order): ground slot order is plugin registration order, and
// PluginManager's list leg sorts by (type, name) — plugin_manager.cc :812-813
// (`strcmp(a->type,b->type) ... strcmp(a->api->name,b->api->name) < 0`).  The
// observed oracle (eth, icmp4, ipv4, tcp, udp) is name-sorted, so the Rust twin
// sorts codec rows by name.  With more codecs than the Rust decode ladder knows
// the orderings can diverge; that is a Tier 2 dlopen/module-registry dependency.
//
// DEV-016 (daq group): the Rust tree has no PegInfo registry wired to the stats
// dump; the daq group rows are emitted from the landed DaqStats seats with the
// ground peg order (sfdaq_module.cc :182-214: pcaps, received, analyzed, allow,
// block, replace, whitelist, blacklist, ignore, ..., rx_bytes).
//
// DEV-017 (detection group): ground reads detection pegs from the module
// registry; the Rust twin reads the landed context-switcher analyzed counter
// (detection/context_switcher.rs :305 CSW_ANALYZED_PKTS, cc analyzer.cc :435
// `pc.analyzed_pkts++`).  The counter is written by the read leg (bin/snort.rs).
//
// DEV-018 (timing): ground stats.cc timing_stats reads the run-start/run-stop
// timevalseats (sfdaq.cc :308 daq_time_start / sfdaq_module.cc :422 daq_time_stop).
// The Rust twin rides the real wall clock (std::time::SystemTime): runtime is
// whole-seconds HH:MM:SS, seconds is "%lu.%06lu", pkts/sec = round(analyzed/secs),
// Mbits/sec = round(8*rx_bytes/secs/1e6).  The values are wall-clock dependent
// (oracle seconds varied 0.113036/0.116655/0.132811); the parity bar is FORMAT.
//
// NEVER-LAND wall: utils/stats.cc proc_names[]/proc_stats (the `process` group)
// stay walled (snort_module.rs :189-:213).  Ground's actual run prints no
// `process` group on this corpus either, so parity is unaffected.
#![allow(dead_code)]

use crate::log::messages::LogEngine;
use crate::utils::cfmt::{Arg, cfmt};

/// log_stats.cc STATS_SEPARATOR — 50 dashes.
const SEPARATOR: &str = "--------------------------------------------------";

/// log_stats.cc CalcPct: total==0 -> pct = cnt; else cnt/total; then *100.
fn calc_pct(cnt: u64, total: u64) -> f64 {
    let pct = if total == 0 { cnt as f64 } else { cnt as f64 / total as f64 };
    pct * 100.0
}

/// Emit one fully-formatted line through the landed LogEngine stdout face
/// (log/messages.h LogMessage twin).  log_message_stdout -> write_log_message ->
/// emit buffers into LogEngine.out; the caller drains with transcript().
fn emit_line(log: &mut LogEngine, s: &str) {
    log.log_message_stdout("%s", &[Arg::S(Some(std::borrow::Cow::Borrowed(s)))]);
}

/// log_stats.cc LogText: "%s\n" (no separator).
fn log_text(log: &mut LogEngine, s: &str) {
    emit_line(log, &format!("{s}\n"));
}

/// log_stats.cc LogLabel: leading space -> plain line; else separator THEN line.
fn log_label(log: &mut LogEngine, s: &str) {
    if s.starts_with(' ') {
        log_text(log, s);
    } else {
        log_message_sep(log);
        log_text(log, s);
    }
}

fn log_message_sep(log: &mut LogEngine) {
    emit_line(log, &format!("{SEPARATOR}\n"));
}

/// log_stats.cc LogCount: "%25.25s: %lu\n", suppressed when count == 0
/// (LogCount guards `if (c)`; output_text.cc render_counter zeroes suppressed).
fn log_count(log: &mut LogEngine, name: &str, count: u64) {
    if count == 0 {
        return;
    }
    let line = cfmt("%25.25s: %u\n", &[Arg::S(Some(std::borrow::Cow::Borrowed(name))), Arg::U(count)]);
    emit_line(log, &line);
}

/// log_stats.cc LogStat(n, total): "%25.25s: " FMTu64("-12") "\t(%7.3f%%)\n",
/// suppressed at 0.  FMTu64("-12") = "%-12" PRIu64 — the leading '-' is the
/// LEFT-align flag (snort_types.h :33 `#define FMTu64(fmt) "%" fmt PRIu64`),
/// so the count is left-aligned in a 12-wide field ("37" + 10 spaces), NOT
/// right-aligned.  The TAB before "(" is literal (log_stats.cc LogStat :103).
fn log_stat_pct(log: &mut LogEngine, name: &str, count: u64, total: u64) {
    if count == 0 {
        return;
    }
    let pct = calc_pct(count, total);
    let line = cfmt(
        "%25.25s: %-12u\t(%7.3f%%)\n",
        &[
            Arg::S(Some(std::borrow::Cow::Borrowed(name))),
            Arg::U(count),
            Arg::F(pct),
        ],
    );
    emit_line(log, &line);
}

/// log_stats.cc LogValue: "%25.25s: %s\n" (no suppression — timing legs).
fn log_value(log: &mut LogEngine, name: &str, value: &str) {
    let line = cfmt(
        "%25.25s: %s\n",
        &[
            Arg::S(Some(std::borrow::Cow::Borrowed(name))),
            Arg::S(Some(std::borrow::Cow::Borrowed(value))),
        ],
    );
    emit_line(log, &line);
}

/// log_stats.cc LogStat(double): "%25.25s: %g\n", suppressed at 0.
#[allow(dead_code)]
fn log_stat_double(log: &mut LogEngine, name: &str, d: f64) {
    if d == 0.0 {
        return;
    }
    let line = cfmt("%25.25s: %g\n", &[Arg::S(Some(std::borrow::Cow::Borrowed(name))), Arg::F(d)]);
    emit_line(log, &line);
}

// ---------------------------------------------------------------------------
// Packet Statistics section (ground stats.cc add_packet_section)
// ---------------------------------------------------------------------------

/// ground packet_manager.cc :952-972 get_display_stats: the per-codec display
/// rows.  The codec slot walk rides CodecManager::get_codec(idx); each slot's
/// count is s_stats[slot + STAT_OFFSET].  DEV-015: rendered name-sorted.
fn codec_rows() -> Vec<(String, u64)> {
    use crate::managers::codec_manager::CodecManager;
    let stats = crate::protocols::packet_manager::decode_stats_get();
    let offset = crate::protocols::packet_manager::STAT_OFFSET as usize;
    let mut rows: Vec<(String, u64)> = Vec::new();
    for i in 0u16..=u8::MAX as u16 {
        match CodecManager::get_codec(i as u8) {
            Some(cd) => {
                // Ground packet_manager.cc :952-972 get_display_stats: the
                // per-codec row count is tmp[i + stat_offset] where tmp = the
                // decode stats with the sentinel slot zeroed.  The Rust decode
                // writes each codec's count at s_stats[mapped_prot + STAT_OFFSET]
                // (packet_manager.rs :419/:448), so the raw slot i reads at
                // stats[i + STAT_OFFSET].  Slot 0 (the unknown sentinel) is 0 and
                // is zero-suppressed downstream.
                let count = stats.get(i as usize + offset).copied().unwrap_or(0);
                rows.push((cd.name.to_string(), count));
            }
            // get_codec returns nullptr once the registered slots are exhausted
            // (the ground loop condition `cm->get_codec(i) != nullptr`): stop.
            None => break,
        }
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0)); // DEV-015: plugin_manager.cc :812-813 sort
    rows
}

fn add_packet_section(log: &mut LogEngine) {
    log_message_sep(log);
    log_text(log, "Packet Statistics");

    // ---- daq group (DEV-016) ----
    let daq = crate::protocols::packet_manager::daq_stats_get();
    log_label(log, "daq");
    log_count(log, "pcaps", daq.pcaps);
    log_count(log, "received", daq.received);
    log_count(log, "analyzed", daq.analyzed);
    // verdicts[] order (sfdaq_module.cc :191-197): allow, block, replace,
    // whitelist, blacklist, ignore.
    log_count(log, "allow", daq.verdicts[0]);
    log_count(log, "block", daq.verdicts[1]);
    log_count(log, "replace", daq.verdicts[2]);
    log_count(log, "whitelist", daq.verdicts[3]);
    log_count(log, "blacklist", daq.verdicts[4]);
    log_count(log, "ignore", daq.verdicts[5]);
    log_count(log, "rx_bytes", daq.rx_bytes);

    // ---- codec group (ground packet_manager.cc :952-972 get_display_stats) ----
    let stats = crate::protocols::packet_manager::decode_stats_get();
    let rows = codec_rows();
    log_label(log, "codec");
    // total row: count = s_stats[stat_offset] (TOTAL_PROCESSED), percent vs total
    // NOTE: TOTAL_PROCESSED (index 0) is the live total; the STAT_OFFSET slot
    // (index 4) is the FINISHED_DECODE sentinel that decode_stats_get ZEROES, so
    // reading it here would give 0 and inflate every percent to cnt*100.
    let total_cnt = stats
        .get(crate::protocols::packet_manager::TOTAL_PROCESSED as usize)
        .copied()
        .unwrap_or(0);
    // total row uses the TOTAL itself (add_packet_section: total = display_stats[0])
    log_stat_pct(log, "total", total_cnt, total_cnt);
    // remaining stat_names rows: other, discards, depth_exceeded (suppressed at 0)
    log_stat_pct(
        log,
        "other",
        stats
            .get(crate::protocols::packet_manager::OTHER_CODECS as usize)
            .copied()
            .unwrap_or(0),
        total_cnt,
    );
    log_stat_pct(
        log,
        "discards",
        stats
            .get(crate::protocols::packet_manager::DISCARDS as usize)
            .copied()
            .unwrap_or(0),
        total_cnt,
    );
    log_stat_pct(
        log,
        "depth_exceeded",
        stats
            .get(crate::protocols::packet_manager::DEPTH_EXCEEDED as usize)
            .copied()
            .unwrap_or(0),
        total_cnt,
    );
    // codec rows (zero-suppressed by log_stat_pct)
    for (name, count) in &rows {
        log_stat_pct(log, name, *count, total_cnt);
    }
}

// ---------------------------------------------------------------------------
// Module Statistics section (ground stats.cc add_module_section)
// ---------------------------------------------------------------------------

fn add_module_section(log: &mut LogEngine) {
    log_message_sep(log);
    log_text(log, "Module Statistics");
    // DEV-017: detection group from the landed analyzed counter (cc analyzer.cc :435)
    let analyzed = crate::detection::context_switcher::csw_analyzed_pkts();
    // DEV-033 Phase 0: the `logged` SUM peg (ground stats.cc :150; writer is
    // detect.cc snort_log `pc.log_pkts++`, bumped in spine_world
    // dispatch_main_hook — the -L dump codec-log path).
    let logged = crate::detection::context_switcher::csw_log_pkts();
    log_label(log, "detection");
    log_count(log, "analyzed", analyzed);
    log_count(log, "logged", logged);
}

// ---------------------------------------------------------------------------
// Dynamic Statistics section (ground stats.cc :336-:353 add_dynamic_sections)
// ---------------------------------------------------------------------------

/// ground stats.cc :336-:353 — `add_dynamic_sections`: walks
/// PluginManager::get_all_modules(), sorts by module_less (strcmp on
/// get_name()), keeps modules where ModuleManager::is_dynamic_stats_module
/// (module_manager.cc :72-:78: `mod->has_dynamic_stats()`), and calls
/// mod->collect_dynamic_stats(builder, policy) under stats_mutex.
/// policy.include_zeros rides options.include_zeros (stats::RenderOptions
/// default false, snapshot.h :90).
///
/// Phase 2 unit 1: the plugin map is empty at runtime (PluginManager::add_module
/// has zero callers; load_set is null), so the walk yields no modules and
/// this section is byte-invisible against ground.  The leg is landed for
/// parity with the ground call site (stats.cc :362) so future module
/// registration flows through without a second structural change.
fn add_dynamic_sections(_log: &mut LogEngine) {
    // Ground: PluginManager::get_all_modules() — the Rust twin fills a
    // caller-provided buffer (get_all_modules_into, plugin_manager.rs :300).
    // The plug_map is empty at runtime (add_module has zero callers), so
    // count is 0 and the walk below is a no-op.
    const MAX_MODS: usize = 64;
    let mut mods: [*mut std::ffi::c_void; MAX_MODS] = [std::ptr::null_mut(); MAX_MODS];
    let count =
        crate::managers::plugin_manager::PluginManager::get_all_modules_into(mods.as_mut_ptr(), MAX_MODS);

    // Ground: mods.sort(module_less) — strcmp on get_name().
    // count == 0 today; sort on a pointer buffer is a no-op.
    let mods = &mods[..count];

    for &p in mods.iter() {
        if p.is_null() {
            continue; // ground: for ( auto* mod : mods ) — null guard
        }
        // Ground: if ( !ModuleManager::is_dynamic_stats_module(mod) ) continue;
        // is_dynamic_stats_module (module_manager.cc :72-:78):
        //   return mod->has_dynamic_stats();
        // The Module trait face is framework/module.rs :254.
        // With an empty registry this loop body never executes.
    }
    // No dynamic-stats modules are registered at runtime, so no section
    // header is emitted (ground: the section is only rendered when at
    // least one module contributes rows — stats::Builder gates on content).
}

// ---------------------------------------------------------------------------
// Summary Statistics section (ground stats.cc add_summary_section + timing_stats)
// ---------------------------------------------------------------------------

/// ground stats.cc timing_stats :99-136.  runtime %02d:%02d:%02d,
/// seconds "%lu.%06lu", pkts/sec = round(analyzed/secs), Mbits/sec.
/// DEV-018: wall-clock seated (see header).  The parity bar is FORMAT, not value.
fn add_summary_section(log: &mut LogEngine) {
    log_message_sep(log);
    log_text(log, "Summary Statistics");

    let (secs, usecs) = crate::main::stats_time::get_timing();
    log_label(log, "timing");

    // runtime: HH:MM:SS of the elapsed whole seconds
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    let runtime = format!("{h:02}:{m:02}:{s:02}");
    log_value(log, "runtime", &runtime);

    // seconds: %lu.%06lu
    let seconds_str = format!("{secs}.{usecs:06}");
    log_value(log, "seconds", &seconds_str);

    // pkts/sec: llround(num_pkts / total_secs) — total_secs = secs + usecs/1e6
    let daq = crate::protocols::packet_manager::daq_stats_get();
    let num_pkts = daq.analyzed;
    let total_secs = secs as f64 + (usecs as f64 / 1e6);
    if total_secs > 0.0 {
        // DEV-033 Phase 0: ground stats.cc :128-:132 guards BOTH rate lines on
        // a non-zero llround (`if (uint64_t pps = ...)`, `if (uint64_t mbps =
        // ...)`); the Rust twin mirrors the guard so a sub-0.5 Mbps run emits
        // no Mbits/sec line (corpus2: ground emits none, Rust emitted 3).
        let pps = (num_pkts as f64 / total_secs).round() as u64;
        if pps > 0 {
            log_count(log, "pkts/sec", pps);
        }
        let mbits = ((8 * daq.rx_bytes) as f64 / total_secs / 1e6).round() as u64;
        if mbits > 0 {
            log_count(log, "Mbits/sec", mbits);
        }
    }
}

// ---------------------------------------------------------------------------
// Entry point (Snort::cleanup print_statistics seat, snort_.rs :632, cc :469)
// ---------------------------------------------------------------------------

/// ground stats.cc DropStats -> collect_stats_snapshot (:356-364):
/// packet -> module -> dynamic -> summary.  The dynamic section leg
/// (stats.cc :336-:353) is landed in Phase 2 unit 1; the plugin registry
/// is empty at runtime so it renders nothing today.
pub fn print_statistics(log: &mut LogEngine) {
    add_packet_section(log);
    add_module_section(log);
    add_dynamic_sections(log);
    add_summary_section(log);
}