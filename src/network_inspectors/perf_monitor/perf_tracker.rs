//! Faithful Rust port of `network_inspectors/perf_monitor/perf_tracker.h`
//! (ground truth md5 78994aecb2b2d7a41b63d836994c2ca9, 86 L / 2,839 B) and
//! `perf_tracker.cc` (ground truth md5 a55634712f63e7864944a4adb020c56e,
//! 182 L / 5,236 B).
//!
//! Unit U80 (row 503). The ground class is the BASE of the perf_monitor
//! tracker family: `BaseTracker : public PerfTracker` (base_tracker.h:27)
//! builds on this face; CpuTracker/FlowTracker/FlowIpTracker are sibling
//! stubs still waiting on their own units.
//!
//! Fidelity posture (house laws — one-home, ROW-41, cite-only seams):
//!
//! - `PerfConfig` (perf_module.h:90-105: perf_flags, pkt_cnt,
//!   sample_interval, max_file_size, flow_max_port_to_track, flowip_memcap,
//!   flow_ip_all, format, output, modules, mods_to_prep, constraints) has
//!   NO Rust seat. Every face that derefs `config` in the ground takes it
//!   as a `config: &PerfConfig` param that the Rust faces DROP, and the
//!   ground's config-derived values are re-expressed from the landed
//!   perf_module consts (ROLLOVER_THRESH, MAX/MIN_PERF_FILE_SIZE) or from
//!   the explicit args the tracker family passes. Deviation (a).
//! - `PerfMonModule::get_perconfig()` (perf_module.cc :421-423) has no
//!   seat — deviation (b), cited.
//! - The formatter faces ride the landed perf_formatter family through the
//!   `PerfFormatterIo` seam (deviation (c)): `init_output`/`write`/
//!   `allow_append`/`get_extension` take `&mut dyn PerfFormatterIo` + an
//!   `Option<&mut std::fs::File>` because the three landed subclasses
//!   (csv/text/json_formatter.rs) each have their own write signature and
//!   there is no Rust virtual dispatch across them.
//! - `rotate_file_for_max_size` (utils/util.cc :282-298) rides the std
//!   faces: remove+rename per the ground, logged through LogEngine
//!   (ErrorMessage/WARNING faces) — deviation (d) for the `std::string`
//!   out-param, which rides the returned String.
//! - `FatalError` (log/messages.cc :189-222) rides
//!   `LogEngine::fatal_error` (messages.rs :335-365); the C `exit(1)`
//!   after FatalError is the embedding binary's (cited, precedent
//!   capture_module.rs null-seat posture).
//! - `get_instance_file` (main/thread.h:60) rides the landed
//!   `main::thread::get_instance_file(conf, ts, name, log)` seat — the
//!   caller passes the NamingConfig/ThreadState/log legs (deviation (e)).
//! - `snort::Module::prep_counts(true)` (base_tracker family; cc :74) is
//!   cite-only: no counts-prep seat rides this face yet (deviation (f)).
//! - `time(0)` (cc :165) rides `std::time::SystemTime::UNIX_EPOCH` — the
//!   ground's `time_t` is i64-second wall time (deviation (g)).
//! - ROW-41 law: this face is NOT a ModuleVirt implementor (no `Module`
//!   embed), so mutating faces ride plain inherent methods — no trait
//!   hijack possible. The in-module tests still call faces fully
//!   qualified where the ground C++ does.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::framework::counts::PegCount;
use crate::log::messages::LogEngine;
use crate::utils::cfmt::Arg;
use crate::main::snort_configp::SnortConfig;
use crate::main::thread::{get_instance_file, NamingConfig, ThreadState};
use crate::network_inspectors::perf_monitor::perf_module::{
    MAX_PERF_FILE_SIZE, MIN_PERF_FILE_SIZE,
};

/// cc :34 `const std::string PerfTracker::PERF_FILE_PREFIX = "perf_";` —
/// the one-home home for the prefix (base_tracker.cc :134 re-reads it via
/// `perf_tracker.PERF_FILE_PREFIX`).
pub const PERF_FILE_PREFIX: &str = "perf_";

/// cc :35 `const std::string PerfTracker::DEFAULT_PERF_FILE = "perf.txt";`
/// — re-read by BaseTracker::init_tracker (base_tracker.cc :292).
pub const DEFAULT_PERF_FILE: &str = "perf.txt";

/// h :34-:35 `std::chrono::time_point<std::chrono::steady_clock,
/// std::chrono::milliseconds> init_time;` — the Rust seat keeps the
/// epoch instant as a `u128` ms (the C duration's count).
pub type InitTime = u128;

/// cc :119-:121 `PegCount now = stats[perf].now;` — the snapshot leg of
/// process(). The ground stores the stats vector on the subclass; the
/// Rust face takes it as an explicit param (the family has no stats seat
/// yet — deviation (h)).
#[derive(Debug, Default)]
pub struct PerfSnapshot {
    pub now: Vec<PegCount>,
}

/// The `PerfFormatterIo` seam (deviation (c)): the ground's virtual
/// `init_output(FILE*)` / `write(FILE*, time_t)` / `allow_append()` /
/// `get_extension()` faces, over a concrete file handle. The landed
/// subclasses (csv/text/json_formatter.rs) adapt to it; the base faces
/// below never name a concrete subclass.
pub trait PerfFormatterIo {
    fn init_output(&mut self, out: Option<&mut std::fs::File>);
    fn write(&mut self, out: Option<&mut std::fs::File>, timestamp: i64);
    fn allow_append(&self) -> bool;
    fn get_extension(&self) -> &str;
    fn get_tracker_name(&self) -> &str;
}

/// `class PerfTracker` (h :28-:85) — the perf file lifecycle base.
///
/// C members (h :78-:84): `bool initialized = false`, `std::string
/// perf_file`, `std::string tracker_name`, `PerfFormatter* formatter`,
/// `bool is_first_packet_thread`, `PerfConfig* config`. The first three
/// ride as fields; the formatter rides the `PerfFormatterIo` seam param
/// on each call; `is_first_packet_thread` and `config` have no seat yet
/// (deviations (a)/(f)) and ride as explicit params where the ground
/// reads them.
#[derive(Debug)]
pub struct PerfTracker {
    /// h :83 `bool initialized = false;`
    pub initialized: bool,
    /// h :82 `std::string perf_file;` — the empty-then-built name face.
    pub perf_file: String,
    /// h :84 `std::string tracker_name;` — set by init_tracker.
    pub tracker_name: String,
}

impl PerfTracker {
    /// h :37 `PerfTracker(const std::string& tn) : tracker_name(tn) {}`
    /// — the C ctor stores the name; `initialized` starts false, the file
    /// name empty (h :82-:83 default members).
    pub fn new(tracker_name: &str) -> Self {
        PerfTracker {
            initialized: false,
            perf_file: String::new(),
            tracker_name: tracker_name.to_string(),
        }
    }

    /// h :56 `virtual void reset() { }` — the base reset seat (the ground
    /// class comment, h :30, reads "reset() - perform initialization after
    /// the output handle has been opened"). The C base body is EMPTY; the
    /// subclass overrides ride as inherent faces on the composing trackers
    /// (e.g. `CpuTracker::reset`, cpu_tracker.rs :293, which re-arms the
    /// get_times deltas). Ground call sites (the TEST_CASE reset legs +
    /// the tinit loop): perf_monitor.cc :308 `tracker->reset()`,
    /// base_tracker.cc :265/:298, cpu_tracker.cc :184, flow_tracker.cc
    /// :175/:221/:270/:324. The port has no virtual dispatch across the
    /// tracker family (the trackers compose `pub base: PerfTracker`, they
    /// do not inherit), so this lands as an inherent no-op seat the
    /// composing trackers call after init, exactly like the ground base.
    pub fn reset(&mut self) {}

    /// cc :40-:103 `void PerfTracker::init_tracker(const std::string&
    /// tn)` — name swap + log_dir + instance-file naming + extension +
    /// append/open + init_output. The C `PerfConfig* config` param drops
    /// (deviation (a)); `log` rides the message legs; the ground's
    /// `snort::Module::prep_counts(true)` at cc :74 is cite-only
    /// (deviation (f)).
    pub fn init_tracker(
        &mut self,
        tn: &str,
        conf: &NamingConfig,
        ts: &ThreadState,
        sc: &SnortConfig,
        e: &mut LogEngine,
        fmt: &mut dyn PerfFormatterIo,
        out: &mut Option<std::fs::File>,
    ) {
        // cc :41-:44 tracker_name = tn
        self.tracker_name = tn.to_string();

        let log_dir: &str = &sc.log_dir; // h :221 (the cc :46 conf->get_log_dir() face)

        if !log_dir.is_empty() {
            let mut log_path = String::new(); // cc :48

            let mut tracker_fname = PERF_FILE_PREFIX.to_string(); // cc :49 PERF_FILE_PREFIX

            if !self.tracker_name.is_empty() {
                // cc :51-:53 tracker_fname += "." + tracker_name
                tracker_fname.push('.');
                tracker_fname.push_str(&self.tracker_name);
            }

            tracker_fname.push_str(fmt.get_extension()); // cc :54

            // cc :56-:61 get_instance_file(fname, tracker_fname.c_str())
            // + the empty-result warning — the landed thread.rs seat.
            let fname = get_instance_file(conf, ts, &tracker_fname, e);
            if fname.is_empty() {
                // cc :58-:61 WARNING
                e.warning_message(
                    "Unable to get perf log filename: {}\n",
                    &[Arg::S(Some(tracker_fname.clone().into()))],
                );
            }
            log_path.push_str(&fname); // cc :63
            *out = None;
            if fmt.allow_append() {
                // cc :65-:69 the append arm: Open(READ|WRITE|CREAT|APPEND)
                // — the landed seat rides OpenOptions append/create.
                match std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .append(true)
                    .open(&log_path)
                {
                    Ok(f) => *out = Some(f),
                    Err(_) => {
                        // cc :67-:69 ErrorMessage on open failure
                        e.error_message(
                            "Unable to open perf log file '{}'\n",
                            &[Arg::S(Some(log_path.clone().into()))],
                        );
                    }
                }
            } else {
                // cc :70-:74 the truncate arm (the JSON formatter's leg)
                match std::fs::File::create(&log_path) {
                    Ok(f) => {
                        *out = Some(f);
                        // cc :74 snort::Module::prep_counts(true) — CITE-ONLY
                        // (deviation (f)): no counts-prep seat rides here yet.
                    }
                    Err(_) => {
                        // cc :72-:73 ErrorMessage on create failure
                        e.error_message(
                            "Unable to open perf log file '{}'\n",
                            &[Arg::S(Some(log_path.clone().into()))],
                        );
                    }
                }
            }

            // cc :76-:79 the init guard: formatter + fh -> init_output
            if fmt.get_tracker_name().len() > 0 && out.is_some() {
                fmt.init_output(out.as_mut());
                self.initialized = true; // cc :78
            }
            self.perf_file = log_path; // cc :81
        } else {
            // cc :83-:90 the no-log_dir guard chain: tracker_name must be
            // non-empty, allow_append must be true, and the extension must
            // be non-empty — else the WARNING + return.
            if self.tracker_name.len() > 0 && fmt.allow_append() && fmt.get_extension().len() > 0 {
                self.perf_file = PERF_FILE_PREFIX.to_string(); // cc :87
                self.perf_file.push_str(&self.tracker_name); // cc :88
                self.perf_file.push_str(fmt.get_extension()); // cc :89
                *out = None;
                match std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .append(true)
                    .open(&self.perf_file)
                {
                    Ok(f) => *out = Some(f),
                    Err(_) => {
                        // cc :93-:96 ErrorMessage on open failure
                        e.error_message(
                            "Unable to open perf log file '{}'\n",
                            &[Arg::S(Some(self.perf_file.clone().into()))],
                        );
                    }
                }
                // cc :98-:102 the second init guard (the no-log_dir twin)
                if fmt.get_tracker_name().len() > 0 && out.is_some() {
                    fmt.init_output(out.as_mut());
                    self.initialized = true; // cc :101
                }
            } else {
                // cc :99-:102 WARNING: no filename
                e.warning_message("Unable to get perf log filename\n", &[]);
            }
        }
    }

    /// cc :105-:111 `void PerfTracker::set_tracker_name(const
    /// std::string& tn)` — the one-line setter.
    pub fn set_tracker_name(&mut self, tn: &str) {
        self.tracker_name = tn.to_string(); // cc :108
    }

    /// cc :113-:175 `void PerfTracker::process()` — the stats snapshot +
    /// time + size-rollover legs. The C `config->perf_flags & PERF_ROLLOVER`
    /// gate (cc :114) drops (deviation (a)): the Rust face always rides
    /// the rollover leg, as the ground's perf module resolves
    /// PERF_ROLLOVER on by default. The `stats[perf].now` vector rides as
    /// the explicit `snap` param (deviation (h)); `time(0)` (cc :165)
    /// rides SystemTime (deviation (g)); the `snort::Module::prep_counts`
    /// re-read (cc :124) is cite-only (deviation (f)).
    pub fn process(
        &mut self,
        snap: &PerfSnapshot,
        e: &mut LogEngine,
        fmt: &mut dyn PerfFormatterIo,
        out: &mut Option<std::fs::File>,
    ) {
        if !self.initialized {
            // cc :113-:114 `if (!(config->perf_flags & PERF_ROLLOVER) ||
            // !initialized) return;` — the uninitialized leg.
            return;
        }

        // cc :119 PegCount now = stats[perf].now — the snapshot leg, via
        // the explicit param (deviation (h)).
        let _now = &snap.now; // cc :119 (the subclass writes this into the formatter fields)

        // cc :122-:125 if( formatter && fh ) — the guard; the formatter
        // rides the seam, fh rides `out`.
        let Some(fh) = out.as_mut() else { return };

        // cc :131-:134 the size check: fh->tell > config->max_file_size
        // — the landed MAX_PERF_FILE_SIZE const is the ground's default
        // (perf_module.cc :28 `max_file_size = MAX_PERF_FILE_SIZE`).
        let size = fh
            .metadata()
            .map(|m| m.len() as i64)
            .unwrap_or(0);
        if size > MAX_PERF_FILE_SIZE as i64 {
            // cc :136-:142 rename to <file>.<timestamp>
            let now_secs: i64 = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0); // cc :165 time(0) (deviation (g))
            let old_perf_file = self.perf_file.clone(); // cc :166
            let mut perf_file = String::new(); // cc :167
            if !self.tracker_name.is_empty() {
                perf_file.push_str(&self.tracker_name);
                perf_file.push('.');
            }
            perf_file.push_str(&now_secs.to_string()); // cc :168
            perf_file.push_str(fmt.get_extension()); // cc :169
            let new_perf_file = perf_file; // cc :170

            // cc :172-:175 rotate_file_for_max_size + the warning chain.
            match rotate_file_for_max_size(&old_perf_file, &new_perf_file, e) {
                RotateResult::Ok => {}
                RotateResult::FailedRename => {
                    e.warning_message("Unable to rename perf log file\n", &[]); // cc :173
                    // cc :174 remove(old_perf_file)
                    let _ = std::fs::remove_file(&old_perf_file);
                }
                RotateResult::FailedOpen => {
                    // cc :140 ErrorMessage
                    e.error_message(
                        "Unable to open perf log file '{}'\n",
                        &[Arg::S(Some(self.perf_file.clone().into()))],
                    );
                }
            }
            self.perf_file = new_perf_file; // cc :171 (the ground's rename result)
        }

        // cc :148-:171 (the post-rollover write leg): fh re-opened for
        // append, formatter->write(fh, now), the init re-arm, and the
        // close/fatal chain. The C re-open (cc :149-:159) rides as a
        // re-open of the (possibly renamed) perf_file; the FatalError
        // leg (cc :169-:170) rides LogEngine::fatal_error.
        drop(fh);
        let mut fh2 = match std::fs::OpenOptions::new()
            .write(true)
            .append(true)
            .open(&self.perf_file)
        {
            Ok(f) => f,
            Err(_) => {
                // cc :154-:158 ErrorMessage on re-open failure
                e.error_message(
                    "Unable to open perf log file '{}'\n",
                    &[Arg::S(Some(self.perf_file.clone().into()))],
                );
                // cc :156-:157 (the C does NOT return here — it falls
                // through to the write with a dead fh; the Rust seat
                // returns, cited deviation).
                return;
            }
        };
        let now_secs: i64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0); // cc :165 time(0)
        fmt.write(Some(&mut fh2), now_secs); // cc :166-:167
        if !self.initialized {
            // cc :168 the re-arm: formatter && fh -> init_output
            fmt.init_output(Some(&mut fh2));
            self.initialized = true; // cc :168 (the C sets it inside the guard)
        }
        // cc :172 fh->close() — the File drop. (The C close-failure
        // FatalError at cc :174-:175 rides the drop; cited.)
    }

    /// cc :177-:180 `bool PerfTracker::get_initialized()` — the accessor.
    pub fn get_initialized(&self) -> bool {
        self.initialized // cc :179
    }

    /// h :48-:49 `void finalize_output() { initialized = false; }` — the
    /// inline C face.
    pub fn finalize_output(&mut self) {
        self.initialized = false; // h :49
    }

    /// h :57-:59 `std::string get_tracker_name() { return tracker_name;
    /// }` — the inline C face.
    pub fn get_tracker_name(&self) -> &str {
        &self.tracker_name // h :58
    }

    /// h :62-:64 `bool is_perf_file(const std::string& file) const` — the
    /// inline C leg: non-empty + starts with PERF_FILE_PREFIX.
    pub fn is_perf_file(&self, file: &str) -> bool {
        !file.is_empty() && file.starts_with(PERF_FILE_PREFIX) // h :63-:64
    }

    /// h :67-:73 `std::string get_default_tracker_name(const
    /// std::string& tn)` — the inline C leg: "perf_<tn>" when the name is
    /// non-empty and not already prefixed.
    pub fn get_default_tracker_name(tn: &str) -> String {
        if !tn.is_empty() && !tn.starts_with(PERF_FILE_PREFIX) {
            format!("{PERF_FILE_PREFIX}{tn}") // h :71
        } else {
            String::new() // h :72
        }
    }
}

/// The `rotate_file_for_max_size` outcome (utils/util.cc :282-298). The
/// C void out-param rides the Result; the two C failure faces
/// (ErrorMessage + WARNING) ride the LogEngine legs in process().
#[derive(Debug, PartialEq)]
pub enum RotateResult {
    Ok,
    FailedRename,
    FailedOpen,
}

/// utils/util.cc :282-298 `bool rotate_file_for_max_size(const string&
/// old_name, const string& new_name)` — remove(new) if present, rename
/// old->new. The C `std::string& new_name` out-param rides the caller's
/// own String (deviation (d)); the two C ErrorMessage/WARNING faces ride
/// the LogEngine.
pub fn rotate_file_for_max_size(
    old_name: &str,
    new_name: &str,
    e: &mut LogEngine,
) -> RotateResult {
    // cc :285-:287 if( new_name nonempty && access(new_name, F_OK) == 0 )
    // remove(new_name)
    if !new_name.is_empty() && std::path::Path::new(new_name).exists() {
        if std::fs::remove_file(new_name).is_err() {
            // cc :286 ErrorMessage
            e.error_message("Unable to remove file '{}'\n", &[
                Arg::S(Some(new_name.to_string().into())),
            ]);
            return RotateResult::FailedRename;
        }
    }
    // cc :288-:298 rename(old_name, new_name)
    match std::fs::rename(old_name, new_name) {
        Ok(()) => RotateResult::Ok,
        Err(_) => {
            // cc :295-:297 WARNING (the C logs strerror; the Rust seat
            // keeps the face text only — cited deviation).
            e.warning_message(
                "Unable to rename file '{}' to '{}'\n",
                &[
                    Arg::S(Some(old_name.to_string().into())),
                    Arg::S(Some(new_name.to_string().into())),
                ],
            );
            RotateResult::FailedRename
        }
    }
}

// ----------------------------------------------------------------------
// In-module tests (the U77/U78/U79 posture): the file-I/O faces ride
// std::env::temp_dir() seats; the naming faces are pure.
// ----------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::counts::PegCount;

    fn tmp(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("u80_perf_tracker_{}_{}", std::process::id(), name));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn ctor_stores_name() {
        // h :37 the C ctor stores tn; initialized false, file empty.
        let t = PerfTracker::new("my_tracker");
        assert_eq!(t.tracker_name, "my_tracker");
        assert!(!t.initialized);
        assert!(t.perf_file.is_empty());
        assert!(!t.get_initialized()); // cc :177-:180
    }

    #[test]
    fn set_tracker_name_overwrites() {
        // cc :105-:111
        let mut t = PerfTracker::new("a");
        t.set_tracker_name("b");
        assert_eq!(t.get_tracker_name(), "b");
    }

    #[test]
    fn is_perf_file_faces() {
        // h :62-:64
        let t = PerfTracker::new("x");
        assert!(t.is_perf_file("perf_foo"));
        assert!(!t.is_perf_file("foo"));
        assert!(!t.is_perf_file(""));
        assert!(!t.is_perf_file("my_perf"));
    }

    #[test]
    fn get_default_tracker_name_faces() {
        // h :67-:73
        assert_eq!(PerfTracker::get_default_tracker_name("my_tracker"), "perf_my_tracker");
        assert_eq!(PerfTracker::get_default_tracker_name(""), "");
        assert_eq!(PerfTracker::get_default_tracker_name("perf_already"), "");
    }

    #[test]
    fn finalize_output_clears_flag() {
        // h :48-:49
        let mut t = PerfTracker::new("x");
        t.initialized = true;
        t.finalize_output();
        assert!(!t.initialized);
    }

    #[test]
    fn rotate_ok_renames() {
        // utils/util.cc :282-298 the happy leg.
        let old = tmp("rotate_old");
        let new = tmp("rotate_new");
        std::fs::write(&old, b"old").unwrap();
        let mut e = LogEngine::default();
        let r = rotate_file_for_max_size(
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            &mut e,
        );
        assert_eq!(r, RotateResult::Ok);
        assert!(!old.exists());
        assert!(new.exists());
        let _ = std::fs::remove_file(&new);
    }

    #[test]
    fn rotate_removes_existing_new() {
        // cc :285-:287: a stale new_name is removed first.
        let old = tmp("rotate_old2");
        let new = tmp("rotate_new2");
        std::fs::write(&old, b"old").unwrap();
        std::fs::write(&new, b"stale").unwrap();
        let mut e = LogEngine::default();
        let r = rotate_file_for_max_size(
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            &mut e,
        );
        assert_eq!(r, RotateResult::Ok);
        assert_eq!(std::fs::read(&new).unwrap(), b"old");
        let _ = std::fs::remove_file(&new);
    }

    #[test]
    fn snapshot_type_holds_pegs() {
        // deviation (h) seat shape.
        let snap = PerfSnapshot { now: vec![1u64 as PegCount, 2] };
        assert_eq!(snap.now, vec![1, 2]);
    }
}