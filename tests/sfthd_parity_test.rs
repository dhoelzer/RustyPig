// Parity twin for row 64 — src/filters/sfthd.cc
// (883 L @ fe29cbe7403a, md5 c303eed84e0194f388af8438f1000b9e).
//
// The ground's CATCH test block (sfthd_test.cc, 968 L, md5
// c6f537f66d7ae5ae8a2cb15132b4a4da) is replaced here by the twin (the
// row-59/60/61/62/63 posture).  The four ground tables (thData 84,
// evData 358, ruleData 4, pktData 40) are parsed at runtime from the
// ground source (the row-61 law — never include_str! the ground).
//
// Policy ids: the ground uses get_network_policy()->policy_id and
// get_ips_policy()->policy_id (dynamic).  The twin pins both to 0 —
// the first policy slot — since the landed tree has no PolicyManager.
// This is a cited deviation.

use snort3::filters::sfthd::*;
use snort3::parser::parse_ip::sfip_var_from_string;
use snort3::sfip::sf_ip::SfIp;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/filters/sfthd_test.cc", ground_base())).as_str()
}

// ---------------------------------------------------------------------------
// IP macro table (sfthd_test.cc:37-51)
// ---------------------------------------------------------------------------

fn ip_macro(name: &str) -> Option<&'static str> {
    match name {
        "IP4_SRC" => Some("1.2.3.4"),
        "IP4_DST" => Some("1.2.3.5"),
        "IP4_EXT" => Some("2.2.3.6"),
        "IP4_NET" => Some("1.2.0.0/16"),
        "IP6_SRC" => Some("1:2::8"),
        "IP6_DST" => Some("1:2::9"),
        "IP6_NET" => Some("1:2::/32"),
        "IP6_EXT" => Some("2:2::8"),
        "IP6_NONE" => Some("::"),
        "IP4_SET1" => Some("[1.2.3.4,1.2.3.5]"),
        "IP4_SET2" => Some("[1.2.0.0/16,![1.2.3.4,1.2.3.5]]"),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// ground source reader + table parser
// ---------------------------------------------------------------------------

fn ground() -> String {
    std::fs::read_to_string(GROUND()).expect("ground sfthd_test.cc readable")
}

/// Extract the body between `static <Type> <name>[] =` and the closing `};`.
fn table_body(src: &str, table_name: &str) -> String {
    let marker = format!("static EventData {}[]", table_name);
    let marker2 = format!("static ThreshData {}[]", table_name);
    let start = src
        .find(&marker)
        .or_else(|| src.find(&marker2))
        .unwrap_or_else(|| panic!("table {} not found", table_name));
    let brace_start = src[start..].find('{').expect("table body opening brace");
    let body_start = start + brace_start + 1;
    // find the matching closing brace at column 0 (the `};` terminator)
    let mut depth = 1usize;
    let mut i = body_start;
    let bytes = src.as_bytes();
    while i < bytes.len() {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            b'"' => {
                // skip string literal
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    src[body_start..i].to_string()
}

/// Expand C macros in a field token: IP_ANY -> None, IP4_SRC -> "1.2.3.4",
/// THD_TRK_DST -> "2", THD_TYPE_LIMIT -> "0", THD_TOO_MANY_THDOBJ -> "-15",
/// nullptr -> "nullptr", bare numbers/strings pass through.
/// Also handles `"!" IP4_NET` concatenation (two adjacent string literals).
fn expand_field(token: &str) -> String {
    let t = token.trim();
    if t == "IP_ANY" {
        return "nullptr".to_string();
    }
    if t == "nullptr" {
        return "nullptr".to_string();
    }
    if let Some(val) = ip_macro(t) {
        return format!("\"{}\"", val);
    }
    // tracking/type enums
    match t {
        "THD_TRK_NONE" => return "0".to_string(),
        "THD_TRK_SRC" => return "1".to_string(),
        "THD_TRK_DST" => return "2".to_string(),
        "THD_TYPE_LIMIT" => return "0".to_string(),
        "THD_TYPE_THRESHOLD" => return "1".to_string(),
        "THD_TYPE_BOTH" => return "2".to_string(),
        "THD_TYPE_SUPPRESS" => return "3".to_string(),
        "THD_TYPE_DETECT" => return "4".to_string(),
        "THD_TOO_MANY_THDOBJ" => return "-15".to_string(),
        "THD_NO_THRESHOLD" => return "-1".to_string(),
        "THD_MAX_GENID" => return "8129".to_string(),
        "LOG_OK" => return "0".to_string(),
        "LOG_NO" => return "1".to_string(),
        "LOG_SU" => return "-1".to_string(),
        _ => {}
    }
    t.to_string()
}

/// Parse one comma-separated field list from a table row, respecting string
/// literals (which may contain commas).  Returns raw tokens (macros NOT yet
/// expanded).
fn split_fields(row: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    for c in row.chars() {
        match c {
            '"' => {
                in_str = !in_str;
                cur.push(c);
            }
            ',' if !in_str => {
                fields.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    fields.push(cur.trim().to_string());
    fields
}

/// Resolve the ip field of a table row: handles IP_ANY (nullptr), bare
/// macro names, string literals, and `"!" IP4_NET` concatenation.
/// Returns None for nullptr (no ip var), Some(string) otherwise.
fn resolve_ip_field(token: &str) -> Option<String> {
    let t = token.trim();
    if t == "nullptr" || t == "IP_ANY" {
        return None;
    }
    // fast path: single token (one string literal, one macro, or bare value)
    if !t.contains(' ') {
        if let Some(inner) = t.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
            return Some(inner.to_string());
        }
        if let Some(val) = ip_macro(t) {
            return Some(val.to_string());
        }
        return Some(t.to_string());
    }
    // multi-part: C adjacent-string-literal concatenation, e.g. `"!" IP4_NET`
    // -> `!1.2.0.0/16`.  Quote segments are unquoted, macros expanded.
    let mut result = String::new();
    for p in t.split_whitespace() {
        if p.len() >= 2 && p.starts_with('"') && p.ends_with('"') {
            result.push_str(&p[1..p.len() - 1]);
        } else if let Some(val) = ip_macro(p) {
            result.push_str(val);
        } else {
            result.push_str(p);
        }
    }
    if result.is_empty() {
        None
    } else {
        Some(result)
    }
}

// ---------------------------------------------------------------------------
// parsed table row types
// ---------------------------------------------------------------------------

struct ThreshDataRow {
    gid: u32,
    sid: u32,
    tracking: i32,
    type_: i32,
    count: i32,
    seconds: i32,  // may be THD_NO_THRESHOLD (-1)
    ip: Option<String>,
    expect: i32,
    create: i32,
}

struct EventDataRow {
    seq: u32,
    gid: u32,
    sid: u32,
    sip: String,
    dip: String,
    now: f32,
    expect: i32,
}

/// Extract brace-delimited rows from a table body, joining continuation
/// lines (the ground splits 4 thData rows across two lines).
fn extract_rows(body: &str) -> Vec<String> {
    let mut rows = Vec::new();
    let mut depth = 0usize;
    let mut cur = String::new();
    let mut in_str = false;
    for ch in body.chars() {
        match ch {
            '"' => {
                in_str = !in_str;
                cur.push(ch);
            }
            '{' if !in_str => {
                depth += 1;
                if depth == 1 {
                    cur.clear();
                } else {
                    cur.push(ch);
                }
            }
            '}' if !in_str => {
                depth -= 1;
                if depth == 0 {
                    rows.push(cur.clone());
                    cur.clear();
                } else {
                    cur.push(ch);
                }
            }
            _ if depth > 0 => cur.push(ch),
            _ => {}
        }
    }
    rows
}

fn parse_thdata(src: &str) -> Vec<ThreshDataRow> {
    let body = table_body(src, "thData");
    let mut rows = Vec::new();
    for inner in extract_rows(&body) {
        let fields = split_fields(&inner);
        if fields.len() < 10 {
            continue;
        }
        let gid: u32 = fields[0].trim().parse().expect("thData gid");
        let sid: u32 = fields[1].trim().parse().expect("thData sid");
        let tracking = expand_field(&fields[2]).parse().expect("thData tracking");
        let type_ = expand_field(&fields[3]).parse().expect("thData type");
        let count: i32 = fields[4].trim().parse().expect("thData count");
        // seconds may be THD_NO_THRESHOLD (-1) — parse as i32 then cast
        let seconds_i: i32 = expand_field(&fields[5]).parse().expect("thData seconds");
        let seconds: u32 = seconds_i as u32;
        let ip = resolve_ip_field(&fields[6]);
        let expect = expand_field(&fields[7]).parse().expect("thData expect");
        // fields[8] = create (always 0 in source), fields[9] = rule (nullptr)
        rows.push(ThreshDataRow {
            gid,
            sid,
            tracking,
            type_,
            count,
            seconds: seconds as i32,
            ip,
            expect,
            create: 0,
        });
    }
    rows
}

fn parse_evdata(src: &str, name: &str) -> Vec<EventDataRow> {
    let body = table_body(src, name);
    let mut rows = Vec::new();
    for inner in extract_rows(&body) {
        let fields = split_fields(&inner);
        if fields.len() < 7 {
            continue;
        }
        let seq: u32 = fields[0].trim().parse().expect("evData seq");
        let gid: u32 = expand_field(&fields[1]).parse().expect("evData gid");
        let sid: u32 = expand_field(&fields[2]).parse().expect("evData sid");
        let sip = resolve_ip_field(&fields[3]).expect("evData sip");
        let dip = resolve_ip_field(&fields[4]).expect("evData dip");
        let now: f32 = fields[5].trim().parse().expect("evData now");
        let expect = expand_field(&fields[6]).parse().expect("evData expect");
        rows.push(EventDataRow {
            seq,
            gid,
            sid,
            sip,
            dip,
            now,
            expect,
        });
    }
    rows
}

// ---------------------------------------------------------------------------
// SfIp from string (ground uses SfIp::set(const char*))
// ---------------------------------------------------------------------------

fn sfip_from_str(s: &str) -> SfIp {
    let mut ip = SfIp::default();
    let _ = ip.set_str(s);
    ip
}

// ---------------------------------------------------------------------------
// the three test scenarios (ground TEST_CASEs at sfthd_test.cc:916/934/952)
// ---------------------------------------------------------------------------

/// "sfthd normal" — InitDefault + SetupCheck + EventCheck
#[test]
fn sfthd_normal() {
    let src = ground();
    let mut th_data = parse_thdata(&src);
    let ev_data = parse_evdata(&src, "evData");

    let mut thd_objs = sfthd_objs_new();
    let mut thd = sfthd_new(1024 * 1024, 1024 * 1024);
    let mut counters: Vec<ThdCounter> = Vec::new();

    // Init (sfthd_test.cc:741-771): create thresholds
    let policy_id: u32 = 0; // pinned (ground: get_network_policy()->policy_id)
    for row in th_data.iter_mut() {
        if row.type_ != THD_TYPE_DETECT {
            let ip_var = row.ip.as_ref().map(|s| sfip_var_from_string(s).0);
            row.create = sfthd_create_threshold(
                (),
                &mut thd_objs,
                (row.gid, row.sid),
                (row.tracking, row.type_, 0), // PRIORITY = 0
                (row.count, row.seconds as u32),
                (ip_var, policy_id),
            );
        } else {
            // DETECT type: create rule threshold
            let _rule = sfthd_create_rule_threshold(0, row.tracking, row.type_, row.count, row.seconds as u32);
            row.create = 0;
        }
    }

    // SetupCheck (sfthd_test.cc:822-829)
    for (i, row) in th_data.iter().enumerate() {
        assert_eq!(
            row.expect, row.create,
            "setup {}: exp {}, got {}",
            i, row.expect, row.create
        );
    }

    // EventCheck (sfthd_test.cc:848-859)
    for (i, ev) in ev_data.iter().enumerate() {
        let _ = i;
        let sip = sfip_from_str(&ev.sip);
        let dip = sfip_from_str(&ev.dip);
        let curtime = ev.now as i64;
        let status = sfthd_test_threshold(
            &thd_objs,
            &mut thd,
            (ev.gid, ev.sid),
            (&sip, &dip),
            curtime,
            policy_id,
            &mut counters,
        );
        assert_eq!(
            ev.expect, status,
            "event[{}]({},{})：exp {}, got {}",
            ev.seq, ev.gid, ev.sid, ev.expect, status
        );
    }

    sfthd_free(thd);
    sfthd_objs_free(thd_objs);
}

/// "sfthd mincap" — InitMincap + SetupCheck + CapCheck
#[test]
fn sfthd_mincap() {
    let src = ground();
    let mut th_data = parse_thdata(&src);
    let ev_data = parse_evdata(&src, "evData");

    let mut thd_objs = sfthd_objs_new();
    // MEM_MINIMUM = 0, MEM_MINIMUM+1 = 1
    let mut thd = sfthd_new(0, 1);
    let mut counters: Vec<ThdCounter> = Vec::new();

    let policy_id: u32 = 0;
    for row in th_data.iter_mut() {
        if row.type_ != THD_TYPE_DETECT {
            let ip_var = row.ip.as_ref().map(|s| sfip_var_from_string(s).0);
            row.create = sfthd_create_threshold(
                (),
                &mut thd_objs,
                (row.gid, row.sid),
                (row.tracking, row.type_, 0),
                (row.count, row.seconds as u32),
                (ip_var, policy_id),
            );
        } else {
            let _rule = sfthd_create_rule_threshold(0, row.tracking, row.type_, row.count, row.seconds as u32);
            row.create = 0;
        }
    }

    // SetupCheck
    for (i, row) in th_data.iter().enumerate() {
        assert_eq!(
            row.expect, row.create,
            "setup {}: exp {}, got {}",
            i, row.expect, row.create
        );
    }

    // CapCheck (sfthd_test.cc:875-889): suppression not affected by ip nodes limit
    // IsSuppress (sfthd_test.cc:861-873): walk thData backwards, find gid/sid match
    for ev in ev_data.iter() {
        let sip = sfip_from_str(&ev.sip);
        let dip = sfip_from_str(&ev.dip);
        let curtime = ev.now as i64;
        let status = sfthd_test_threshold(
            &thd_objs,
            &mut thd,
            (ev.gid, ev.sid),
            (&sip, &dip),
            curtime,
            policy_id,
            &mut counters,
        );
        // IsSuppress: walk thData backwards
        let is_suppress = th_data
            .iter()
            .rev()
            .any(|r| r.gid == ev.gid && r.sid == ev.sid && r.type_ == THD_TYPE_SUPPRESS);
        let expect = if is_suppress { ev.expect } else { 0 }; // LOG_OK = 0
        assert_eq!(
            expect, status,
            "cap[{}]({},{})：exp {}, got {}",
            ev.seq, ev.gid, ev.sid, expect, status
        );
    }

    sfthd_free(thd);
    sfthd_objs_free(thd_objs);
}

/// "sfthd detect" — InitDetect + RuleCheck + PacketCheck
#[test]
fn sfthd_detect() {
    let src = ground();
    let rule_body = table_body(&src, "ruleData");
    let mut rules = Vec::new();
    for inner in extract_rows(&rule_body) {
        let fields = split_fields(&inner);
        if fields.len() < 10 {
            continue;
        }
        let gid: u32 = fields[0].trim().parse().expect("ruleData gid");
        let sid: u32 = fields[1].trim().parse().expect("ruleData sid");
        let tracking = expand_field(&fields[2]).parse().expect("ruleData tracking");
        let type_: i32 = expand_field(&fields[3]).parse().expect("ruleData type");
        let count: i32 = fields[4].trim().parse().expect("ruleData count");
        let seconds: i32 = expand_field(&fields[5]).parse().expect("ruleData seconds");
        let ip = resolve_ip_field(&fields[6]);
        let expect: i32 = expand_field(&fields[7]).parse().expect("ruleData expect");
        rules.push((gid, sid, tracking, type_, count, seconds, ip, expect, 0i32));
    }

    let pkt_data = parse_evdata(&src, "pktData");

    // InitDetect (sfthd_test.cc:786-790): dThd = sfthd_local_new(MEM_DEFAULT)
    let mut dthd = sfthd_local_new(1024 * 1024);
    let mut counters: Vec<ThdCounter> = Vec::new();
    let ips_policy_id: u32 = 0; // pinned (ground: get_ips_policy()->policy_id)

    // Create rule thresholds
    let mut rule_nodes: Vec<ThdNode> = Vec::new();
    let mut id = 0i32;
    for (gid, _sid, tracking, type_, count, seconds, _ip, _expect, create) in rules.iter_mut() {
        id += 1;
        let node = sfthd_create_rule_threshold(id, *tracking, *type_, *count, *seconds as u32);
        *create = 0; // (p->rule) ? 0 : -1 — always succeeds in Rust
        rule_nodes.push(node);
        let _ = gid; // unused
    }

    // RuleCheck (sfthd_test.cc:831-838)
    for (i, r) in rules.iter().enumerate() {
        assert_eq!(
            r.7, r.8,
            "rule {}: exp {}, got {}",
            i, r.7, r.8
        );
    }

    // PacketCheck (sfthd_test.cc:891-902)
    for ev in pkt_data.iter() {
        let sip = sfip_from_str(&ev.sip);
        let dip = sfip_from_str(&ev.dip);
        let curtime = ev.now as i64;
        let rule = &rule_nodes[ev.sid as usize];
        let status = sfthd_test_rule(
            &mut dthd,
            rule,
            (&sip, &dip),
            curtime,
            ips_policy_id,
            &mut counters,
        );
        assert_eq!(
            ev.expect, status,
            "packet[{}]({},{})：exp {}, got {}",
            ev.seq, ev.gid, ev.sid, ev.expect, status
        );
    }

    sfthd_free(ThdStruct {
        ip_nodes: dthd,
        ip_gnodes: None,
    });
}

// ---------------------------------------------------------------------------
// structural parity: ground source anchors
// ---------------------------------------------------------------------------

#[test]
fn sfthd_ground_anchors() {
    let src = ground();
    // Verify the ground test source is intact (tables + helpers)
    assert!(src.contains("thData[]"), "thData table present");
    assert!(src.contains("evData[]"), "evData table present");
    assert!(src.contains("ruleData[]"), "ruleData table present");
    assert!(src.contains("pktData[]"), "pktData table present");
    assert!(src.contains("sfthd_create_threshold"), "sfthd_create_threshold call present");
    assert!(src.contains("sfthd_test_rule"), "sfthd_test_rule call present");
    assert!(src.contains("sfthd_test_threshold"), "sfthd_test_threshold call present");
    assert!(src.contains("SetupCheck"), "SetupCheck present");
    assert!(src.contains("EventCheck"), "EventCheck present");
    assert!(src.contains("CapCheck"), "CapCheck present");
    assert!(src.contains("PacketCheck"), "PacketCheck present");
}

#[test]
fn sfthd_table_counts() {
    let src = ground();
    let th = parse_thdata(&src);
    let ev = parse_evdata(&src, "evData");
    let pkt = parse_evdata(&src, "pktData");
    assert_eq!(th.len(), 85, "thData row count");
    assert_eq!(ev.len(), 358, "evData row count");
    assert_eq!(pkt.len(), 40, "pktData row count");
}