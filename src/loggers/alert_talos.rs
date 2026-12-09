// alert_talos - ported from loggers/alert_talos.cc (241 L)
// Original: 241 lines, md5: 8668bb1e961443228ace286216dacfde @ fe29cbe7403a
//
// "output event in Talos alert format" logger.
//
// Deviations (documented):
// - ground prints via std::cout with isatty() color codes; Rust writes
//   through an injected sink (impl Write). The color logic (gid 1 -> red,
//   3 -> green, default -> yellow) is reproduced exactly; the isatty gate
//   becomes a caller-supplied bool.
// - ground THREAD_LOCAL AlertLog* talos_log -> owned by TalosLogger.
// - ground SFDAQ::get_input_spec() is a static; Rust sfdaq.rs:702 exposes
//   it as an instance method returning Option<&str>; open() takes the
//   spec as a parameter.
// - ground sets rule.key = key.str() inside the map value even though the
//   map key is the same string; reproduced for fidelity.

use std::collections::BTreeMap;
use std::io::Write;

use crate::events::event::Event;
use crate::framework::logger::{Logger, LogApi, OUTPUT_TYPE_FLAG_ALERT, LOGAPI_VERSION};
use crate::framework::base_api::{BaseApi, PlugType};

/// S_NAME - ground: alert_talos.cc:85 `#define S_NAME "alert_talos"`
pub const S_NAME: &str = "alert_talos";

/// s_help - ground: alert_talos.cc:86 `#define s_help "output event in Talos alert format"`
pub const S_HELP: &str = "output event in Talos alert format";

/// AlertLog::Rule - ground: alert_talos.cc:39-48
#[derive(Debug, Clone, Default)]
pub struct TalosRule {
    /// ground: string key (alert_talos.cc:41)
    pub key: String,

    /// ground: string msg (alert_talos.cc:42)
    pub msg: String,

    /// ground: uint32_t gid = 0 (alert_talos.cc:43)
    pub gid: u32,

    /// ground: uint32_t sid = 0 (alert_talos.cc:44)
    pub sid: u32,

    /// ground: uint32_t rev = 0 (alert_talos.cc:45)
    pub rev: u32,

    /// ground: unsigned count = 0 (alert_talos.cc:46)
    pub count: u32,
}

/// AlertLog - ground: alert_talos.cc:37-49 (struct AlertLog)
///
/// ground: string name; map<string, Rule> alerts;
#[derive(Debug, Default)]
pub struct AlertLog {
    /// ground: string name (alert_talos.cc:38)
    pub name: String,

    /// ground: map<string, Rule> alerts (alert_talos.cc:48)
    /// Rust: BTreeMap for deterministic iteration order (std::map is also ordered).
    pub alerts: BTreeMap<String, TalosRule>,
}

impl AlertLog {
    /// ground: void AlertLog::Rule::print() (alert_talos.cc:53-75)
    ///
    /// Prints: "\t" << key << " " << color << msg << reset << " (alerts: " << count << ")" << endl
    /// Color: isatty(stdout) -> gid 1 = red (ESC[31m), gid 3 = green (ESC[32m),
    ///        default = yellow (ESC[33m); reset = ESC[0m
    /// Rust: isatty gate becomes caller-supplied `color` bool.
    pub fn print_rule(&self, rule: &TalosRule, out: &mut impl Write, color: bool) {
        let mut color_code = "";
        let mut reset = "";

        if color {
            // ground :57-70: isatty(fileno(stdout)) gate
            reset = "\x1b[0m";
            color_code = match rule.gid {
                1 => "\x1b[31m",  // ground :61-62: case 1: color = "\x1b[31m"
                3 => "\x1b[32m",  // ground :64-65: case 3: color = "\x1b[32m"
                _ => "\x1b[33m",  // ground :67-68: default: color = "\x1b[33m"
            };
        }

        // ground :72-74:
        //   cout << "\t" << key << " " << color << msg << reset
        //        << " (alerts: " << count << ")" << endl;
        let _ = writeln!(
            out,
            "\t{} {}{}{} (alerts: {})",
            rule.key, color_code, rule.msg, reset, rule.count
        );
    }
}

/// TalosModule - ground: alert_talos.cc:88-93 (class TalosModule : public Module)
///
/// s_params is empty (just PT_MAX terminator), so no config fields.
#[derive(Debug, Default)]
pub struct TalosModuleConfig;

impl TalosModuleConfig {
    /// ground: TalosModule() : Module(S_NAME, s_help, s_params) { } (alert_talos.cc:90)
    pub fn new() -> Self {
        Self
    }
}

/// TalosLogger - ground: alert_talos.cc:100-108 (class TalosLogger : public Logger)
pub struct TalosLogger {
    /// ground: static THREAD_LOCAL AlertLog* talos_log (alert_talos.cc:51)
    talos_log: Option<AlertLog>,
}

impl TalosLogger {
    /// ground: TalosLogger(TalosModule*) { } (alert_talos.cc:103)
    pub fn new(_m: &TalosModuleConfig) -> Self {
        Self { talos_log: None }
    }

    /// ground: void TalosLogger::open() (alert_talos.cc:110-119)
    ///
    /// ground:
    ///   talos_log = new AlertLog;
    ///   string ifname = string(SFDAQ::get_input_spec());
    ///   size_t sep_pos = ifname.find_last_of("/\\");
    ///   if ( sep_pos != string::npos ) ifname = ifname.substr(sep_pos+1);
    ///   talos_log->name = std::move(ifname);
    ///
    /// Rust: input_spec supplied by caller (ground reads the SFDAQ static).
    pub fn open(&mut self, input_spec: &str) {
        let mut log = AlertLog::default();

        // ground :113-117: strip path from input spec
        let sep_pos = input_spec.rfind('/').or_else(|| input_spec.rfind('\\'));
        let ifname = match sep_pos {
            Some(pos) => &input_spec[pos + 1..],
            None => input_spec,
        };

        log.name = ifname.to_string();
        self.talos_log = Some(log);
    }

    /// ground: void TalosLogger::close() (alert_talos.cc:121-138)
    ///
    /// Prints the alert summary to the sink.
    pub fn close(&mut self, out: &mut impl Write, color: bool) {
        let Some(log) = self.talos_log.take() else {
            // ground :123-124: if ( !talos_log ) return;
            return;
        };

        // ground :126: cout << endl << "##### " << talos_log->name << " #####" << endl;
        let _ = writeln!(out, "\n##### {} #####", log.name);

        // ground :128-131:
        //   if ( alerts.size() == 0 ) cout << "\tNo alerts" << endl;
        if log.alerts.is_empty() {
            let _ = writeln!(out, "\tNo alerts");
        }

        // ground :133-136: for ( auto& kv : alerts ) kv.second.print();
        for rule in log.alerts.values() {
            log.print_rule(rule, out, color);
        }

        // ground :138: cout << "#####" << endl;
        let _ = writeln!(out, "#####");
    }

    /// ground: void TalosLogger::alert(Packet*, const char* msg, const Event& event)
    /// (alert_talos.cc:140-172)
    pub fn alert(&mut self, msg: &str, event: &Event) {
        let Some(log) = self.talos_log.as_mut() else {
            return;  // ground would deref null talos_log; Rust guards
        };

        // ground :143-146:
        //   uint32_t gid, sid, rev;
        //   event.get_sig_ids(gid, sid, rev);
        //   key << "[" << gid << ":" << sid << ":" << rev << "]";
        let (gid, sid, rev) = event.get_sig_ids();
        let key = format!("[{}:{}:{}]", gid, sid, rev);

        // ground :148: auto rule_iter = alerts.find(key.str());
        if let Some(rule) = log.alerts.get_mut(&key) {
            // ground :152-155: rule_iter->second.count += 1; return;
            rule.count += 1;
            return;
        }

        // ground :157: message = string(msg);
        let mut message = msg.to_string();

        // ground :159-160: if ( message.length() < 2 ) return;
        if message.len() < 2 {
            return;
        }

        // ground :162-163: remove quotes
        //   message.erase(0,1); message.pop_back();
        message.remove(0);
        message.pop();

        // ground :165-170:
        //   rule.key = key.str(); rule.msg = std::move(message);
        //   rule.gid = gid; rule.sid = sid; rule.rev = rev; rule.count = 1;
        //   alerts[key.str()] = std::move(rule);
        log.alerts.insert(key.clone(), TalosRule {
            key,  // ground :165: rule.key = key.str()
            msg: message,
            gid,
            sid,
            rev,
            count: 1,
        });
    }
}

/// talos_api - ground: alert_talos.cc:196-210 (static LogApi talos_api)
pub fn talos_api() -> LogApi {
    let base = BaseApi::new(PlugType::PtLogger);
    // ground :199-207: PT_LOGGER, sizeof(LogApi), LOGAPI_VERSION, 0,
    //   API_RESERVED, API_OPTIONS, S_NAME, s_help, mod_ctor, mod_dtor
    LogApi::new(base, OUTPUT_TYPE_FLAG_ALERT)
}

/// alert_talos[] - ground: alert_talos.cc:216-219 (or snort_plugins[] under BUILDING_SO)
pub fn alert_talos_apis() -> Vec<BaseApi> {
    vec![talos_api().base]
}
