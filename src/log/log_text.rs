//! `log/log_text.h` (64 L, md5 `b28ac28f90d40fa95c6590b2e609affd`).
//!
//! Log text — the `Log*` functions the alert loggers (alert_fast/full/csv/...)
//! depend on to render packet/header/payload fragments into a TextLog.
//! Ground: `/opt/data/snort3-src/src/log/log_text.cc` (1369 L) +
//! `/opt/data/snort3-src/src/log/log_text.h` (64 L).
//!
//! PORT STATUS — PARTIAL (Tier 1 item 4, alert/log output path):
//! The ground log_text.cc is a large cluster of functions that read typed
//! protocol headers (eth::EtherHdr, ip::IP4Hdr, tcp::TCPHdr, ICMPHdr) and
//! Packet internals (pkth->ts, context->conf, flow->gadget). The Rust Packet
//! carries raw `data` + `linktype` + decode layers (Layer { start, prot_id,
//! length }), NOT typed header pointers, and the decoder that populates
//! p->layers is not yet ported (layer.rs:22 "the decoder (not yet ported)
//! populates p->layers; this returns null until then"). The typed-header
//! Log* functions that depend on p->layers / pkth / context (LogEthHeader/
//! LogTCPHeader/LogUDPHeader/LogICMPHeader/Log2ndHeader/LogIPPkt/LogPayload/
//! LogTimeStamp/LogPriorityData/LogAppID/LogXrefs/LogNetData) remain BLOCKED
//! until the typed-header decode surface lands.
//!
//! UNBLOCKED (Tier 2 lever H, DEV-027 partial): the IPv4/IPv6 header dump
//! cluster now lands, reading the typed headers from the `IpApi` seat
//! (`p.ptrs.ip_api`, stamped by the codec adapter at codec_manager.rs:319)
//! rather than from p->layers:
//! - `log_ip_addrs()`  — ground log_text.cc:267-313 (addr:port / bare form).
//! - `log_ip_header()` — ground log_text.cc:319-406 (proto/TTL/TOS/ID/
//!   IpLen/DgmLen + RB/DF/MF flags + option dump + fragment line).
//! - `log_ip_options()`— ground log_text.cc:170-250 (IPv4 option printer,
//!   two-pass count-then-print via IpOptionIterator).
//! These take an explicit `&SnortConfig` (the conf-threading deviation, see
//! the lever-H block below) and use the landed `Ipv4`/`Ipv6`/`IpApi`/
//! `IpOptionIterator` accessors. The IPv6 fragment line is a documented
//! deviation (no IP6Frag seat); conf comes from the caller, not p->context.
//!
//! What landed earlier (portable, ground-faithful, unit-tested):
//! - `log_char_data()` — the payload character dumper (ground
//!   log_text.cc:1056-1088), a PURE byte->TextLog function needing only
//!   TextLog_Putc / TextLog_NewLine, both of which exist in Rust
//!   (text_log.rs:279 putc; newline = putc('\n'), text_log.h:69).
//!
//! Deviations:
//! - The C `LogText` struct (log_text.h:25-60) is NOT a distinct Rust type;
//!   the Rust landing integrates log text into `TextLog` (log/text_log.rs),
//!   so the old empty `LogText` stub is removed (no Rust code referenced it —
//!   log_stats.rs / stats_dump.rs "LogText" are the ground log_stats.cc
//!   LogText(const char*, FILE*) symbol, a DIFFERENT function, not this struct).
//! - Ground `LogCharData` is `static` (file-local); Rust makes it `pub` so
//!   the future LogNetData/LogPayload wrappers (and the alert loggers) can
//!   reach it. Ground signature `(TextLog*, const uint8_t*, int len)`; Rust
//!   `(TextLog*, &[u8], Clock, LogEngine)` — the `now`/`log` params ride the
//!   Rust TextLog write face (putc needs them); ground TextLog carries them
//!   implicitly.

use crate::log::text_log::{TextLog, Clock};
use crate::log::messages::LogEngine;

/// `log_char_data` (ground: log_text.cc:1056-1088, `static`).
/// Dumps the printable characters of a byte buffer into the TextLog:
/// bytes in (0x1F, 0x7F) print as-is, everything else prints as '.'.
/// A space + newline is inserted every 64 bytes (lineCount == 64), and a
/// trailing ' ' + '\n' + ' ' is slammed on the back (cc:1084-1087).
///
/// Pure byte -> TextLog function — NO typed-header / Packet dependency, so
/// it lands now while the typed-header Log* cluster is blocked (see module
/// doc). Ground cites: cc:1057-1058 null/empty guard, cc:1064-1073 printable
/// test + putc, cc:1075-1079 64-byte line break, cc:1084-1087 tail.
pub fn log_char_data(
    log: &mut TextLog,
    data: &[u8],
    now: &mut Clock,
    engine: &mut LogEngine,
) {
    // cc:1057-1058: if ( !data ) return;  (empty slice == null/len 0)
    if data.is_empty() {
        return;
    }

    let mut line_count: i32 = 0; // cc:1063 int lineCount = 0;

    for &b in data {
        // cc:1064-1073: printable test + TextLog_Putc.
        if b > 0x1F && b < 0x7F {
            // cc:1066-1067: /* printable */ TextLog_Putc(log, *pb);
            let _ = log.putc(b, now, engine);
        } else {
            // cc:1070-1071: /* not printable */ TextLog_Putc(log, '.');
            let _ = log.putc(b'.' as u8, now, engine);
        }

        // cc:1075-1079: if ( ++lineCount == 64 ) { putc(' '); NewLine; lineCount = 0; }
        line_count += 1;
        if line_count == 64 {
            let _ = log.putc(b' ' as u8, now, engine); // cc:1077
            let _ = log.putc(b'\n' as u8, now, engine); // cc:1078 TextLog_NewLine
            line_count = 0; // cc:1079
        }
    }

    // cc:1084-1087: /* slam a \n on the back */ putc(' '); NewLine; putc(' ');
    let _ = log.putc(b' ' as u8, now, engine); // cc:1085
    let _ = log.putc(b'\n' as u8, now, engine); // cc:1086 TextLog_NewLine
    let _ = log.putc(b' ' as u8, now, engine); // cc:1087
}

// ============================================================================
// Tier 2 lever H — LogIpAddrs / LogIPHeader / LogIpOptions
// (ground log_text.cc:267-313 / :319-406 / :170-250).
//
// These are the typed-header IP log printers. They land NOW (lever H) because
// every face they need has landed:
//   - Rust `Ipv4`/`Ipv6` carry wire-order seats with the ground flag/offset
//     accessors (ipv4.rs rb/df/mf/off/off_w_flags/has_options; ipv6.rs
//     hop_limit/traffic_class/payload_length).
//   - `IpApi` is stamped via set_ip4/set_ip6 from the live decode adapter
//     (codec_manager.rs:319), and exposes get_src/get_dst/get_ip4h/get_ip6h/
//     is_ip/is_ip4/is_ip6/pay_len (ip_api.rs).
//   - `SfIp::ntop`, `util_net::obfuscate_ip_to_text`, and
//     `log::log::get_protocol_name` (lever G) all exist.
//
// CONF SOURCE DEVIATION (documented): ground reads `p->context->conf->...`,
// but the Rust `Packet::context` seat is null in the ported spine — ground
// populates it in the inspector pin path (plugin_manager.cc:484 `p->context =
// c`), which is DEV-029 territory and not ported. So the conf is taken as an
// EXPLICIT `&SnortConfig` parameter (the house idiom: `log_char_data` takes
// `now`/`engine` explicitly rather than reading a global). The CALLER resolves
// it — typically `SnortConfig::get_conf()` (the thread-local, snort_configp.rs
// :1151) — matching the ground comment at snort_configp.rs:1148-1150 that
// prefers `packet->context->conf` but permits the thread-local `get_conf()`.
//
// IPv6 FRAGMENT DEVIATION (documented, carried from recon): ground
// LogIPHeader:350/363-369 reads `layer::get_inner_ip6_frag()` for the IPv6
// fragment id/RB/MF/offset. The Rust port has NO `IP6Frag` struct seat and no
// `get_inner_ip6_frag` (only the byte-0 `ip6f_nxt` deviation precedent at
// packet_manager.rs:356-361 / cd_frag.rs:179). So the IPv6 fragment line emits
// `ID:0` and skips the RB/MF/offset flags, exactly as the landed
// `IpApi::off()`/`off_w_flags()` IPv6 path already does (ip_api.rs:322/:335
// "DEVIATION: the IPv6 path needs layer::get_inner_ip6_frag() (not ported)").
// ============================================================================

use crate::main::snort_configp::SnortConfig;
use crate::protocols::packet::Packet;
use crate::sfip::sf_cidr::SfCidr;
use crate::sfip::sf_ip::SfIp;
use crate::utils::cfmt::{cfmt, Arg};
use crate::utils::util_net::{obfuscate_ip_to_text, InetBuf};

/// Render an `InetBuf` (`[u8; INET6_ADDRSTRLEN]`, NUL-terminated) as a `&str`
/// for a cfmt `%s` arg — the C `const char*` seat the ground `TextLog_Print`
/// receives from `sfip_ntop`/`ObfuscateIpToText`.
fn inetbuf_to_str(ab: &InetBuf) -> std::borrow::Cow<'_, str> {
    // The buffer is NUL-terminated (obfuscate_ip_to_text sets ab[0]=0 and
    // write_clipped NUL-terminates); take the bytes up to the first NUL.
    let end = ab.iter().position(|&b| b == 0).unwrap_or(ab.len());
    std::str::from_utf8(&ab[..end]).unwrap_or("<invalid>").into()
}

/// Render an `Option<&SfIp>` as the ground `sfip_ntop(ip, buf, sizeof(buf))`
/// would: the dotted/colon text, or an empty string for a null seat. Ground
/// `sfip_ntop` returns the buffer seat (never null for a valid ip); the Rust
/// `SfIp::ntop` returns `Option<String>`, so a None seat renders empty.
fn sfip_ntop_str(ip: Option<&SfIp>) -> String {
    match ip {
        Some(ip) => ip.ntop(false).unwrap_or_default(),
        None => String::new(),
    }
}

/// NUL-safe wrapper for `get_protocol_name`'s raw `*const c_char`.
///
/// `get_protocol_name` returns null before `InitProtoNames()` runs (the port's
/// documented deviation vs ground's debug-only assert — log.rs :103-109), and
/// a null slot also yields null. `CStr::from_ptr(null)` is UB, so a null in
/// falls back to the `"PROTO:???"` marker ground's print path would never hit
/// (ground's table is always live at call time, snort.cc:117 inits before any
/// log). Returns a `&'static str` so the cfmt arg borrows cleanly.
fn proto_name_str(name: *const std::os::raw::c_char) -> &'static str {
    if name.is_null() {
        return "PROTO:???";
    }
    unsafe { std::ffi::CStr::from_ptr(name) }.to_str().unwrap_or("PROTO:???")
}

/// `LogPriorityData` (ground log_text.cc:75-83).
///
/// Prints the event's classification type (when set) and priority into the
/// TextLog. Ground:
///
/// ```text
/// void LogPriorityData(TextLog* log, const Event& e)
/// {
///     const char* ct = e.get_class_type();
///
///     if ( ct )
///         TextLog_Print(log, "[Classification: %s] ", ct);
///
///     TextLog_Print(log, "[Priority: %d] ", e.get_priority());
/// }
/// ```
///
/// CONF/CONTEXT DEVIATION: none — this printer reads only the `Event`, which
/// the Rust twin already carries (`get_class_type`/`get_priority`, event.rs
/// :178/:194). The `TextLog`/`Clock`/`LogEngine` threading matches the house
/// idiom used by `log_ip_addrs`/`log_net_data`.
pub fn log_priority_data(
    log: &mut TextLog,
    e: &crate::events::event::Event,
    now: &mut Clock,
    engine: &mut LogEngine,
) {
    // cc:77-80: const char* ct = e.get_class_type(); if ( ct )
    //     TextLog_Print(log, "[Classification: %s] ", ct);
    if let Some(ct) = e.get_class_type() {
        let _ = log.print(
            "[Classification: %s] ",
            &[Arg::S(Some(ct.into()))],
            now,
            engine,
        );
    }

    // cc:82: TextLog_Print(log, "[Priority: %d] ", e.get_priority());
    let _ = log.print(
        "[Priority: %d] ",
        &[Arg::U(e.get_priority() as u64)],
        now,
        engine,
    );
}

/// `LogTimeStamp` (ground log_text.cc:60-65).
///
/// Prints the packet's DAQ timestamp via `ts_print(&p->pkth->ts, buf)`.
/// Rust reads `pkth->ts_sec`/`ts_usec` (ips_context.rs DAQ_PktHdr_t) and
/// formats `%lu.%06lu` — the ground `ts_print` shape (util_time.cc). Null
/// `pkth` guards print the empty string (the DAQ seat is optional in Rust).
pub fn log_time_stamp(
    log: &mut TextLog,
    p: &Packet,
    now: &mut Clock,
    engine: &mut LogEngine,
) {
    // cc:62-64: ts_print(&p->pkth->ts, timestamp); TextLog_Puts(log, timestamp);
    if p.pkth.is_null() {
        // DEVIATION: ground trusts pkth non-null; Rust guards (no UB).
        return;
    }
    let hdr = unsafe { &*p.pkth };
    let _ = log.print(
        "%lu.%06lu",
        &[Arg::U(hdr.ts_sec as u64), Arg::U(hdr.ts_usec as u64)],
        now,
        engine,
    );
}

/// `LogTCPHeader` (ground log_text.cc:581-623).
///
/// Prints the TCP flag string, Seq/Ack/Win/TcpLen, optional UrgPtr, then the
/// TCP options (via `log_tcp_options`) when present. Null `ptrs.tcph` prints
/// "TCP header truncated\n". The flag string follows the ground
/// `tcp::TCPHdr::stringify_flags` (tcp.h:194-207): 8 chars `12UAPRSF` with
/// `*` for unset bits (order: RES1 RES2 URG ACK PUSH RST SYN FIN).
pub fn log_tcp_header(
    log: &mut TextLog,
    p: &Packet,
    now: &mut Clock,
    engine: &mut LogEngine,
) {
    // cc:585-590: if (tcph == nullptr) { "TCP header truncated\n"; return; }
    if p.ptrs.tcph.is_null() {
        let _ = log.print("TCP header truncated\n", &[], now, engine);
        return;
    }
    let tcph = unsafe { &*p.ptrs.tcph };

    // Ground tcp.h:32-41 the flag bits. TH_RES1=TH_CWR(0x80), TH_RES2=
    // TH_ECE(0x40) (tcp.h:40-41). cd_tcp.rs carries TH_FIN/SYN/RST/PUSH/
    // ACK/URG; the RES1/RES2 (CWR/ECE) rows ride here as local consts.
    const TH_FIN: u8 = 0x01;
    const TH_SYN: u8 = 0x02;
    const TH_RST: u8 = 0x04;
    const TH_PUSH: u8 = 0x08;
    const TH_ACK: u8 = 0x10;
    const TH_URG: u8 = 0x20;
    const TH_RES2: u8 = 0x40; // TH_ECE
    const TH_RES1: u8 = 0x80; // TH_CWR

    // cc:592-593: tcph->stringify_flags(tcpFlags); TextLog_Puts(log, tcpFlags);
    // Ground tcp.h:194-207: '1'/'*' RES1, '2'/'*' RES2, 'U'/'*' URG,
    // 'A'/'*' ACK, 'P'/'*' PUSH, 'R'/'*' RST, 'S'/'*' SYN, 'F'/'*' FIN.
    let f = tcph.th_flags;
    let flag_str = format!(
        "{}{}{}{}{}{}{}{}",
        if f & TH_RES1 != 0 { '1' } else { '*' },
        if f & TH_RES2 != 0 { '2' } else { '*' },
        if f & TH_URG != 0 { 'U' } else { '*' },
        if f & TH_ACK != 0 { 'A' } else { '*' },
        if f & TH_PUSH != 0 { 'P' } else { '*' },
        if f & TH_RST != 0 { 'R' } else { '*' },
        if f & TH_SYN != 0 { 'S' } else { '*' },
        if f & TH_FIN != 0 { 'F' } else { '*' },
    );
    let _ = log.print("%s", &[Arg::S(Some(flag_str.into()))], now, engine);

    // cc:595-598: " Seq: 0x%lX  Ack: 0x%lX  Win: 0x%X  TcpLen: %d"
    //   ntohl(th_seq), ntohl(th_ack), ntohs(th_win), tcph->off()
    let seq = u32::from_be(tcph.th_seq);
    let ack = u32::from_be(tcph.th_ack);
    let win = u16::from_be(tcph.th_win);
    let tcp_len = tcph.off() as u64;
    let _ = log.print(
        " Seq: 0x%X  Ack: 0x%X  Win: 0x%X  TcpLen: %d",
        &[Arg::U(seq as u64), Arg::U(ack as u64), Arg::U(win as u64), Arg::U(tcp_len)],
        now,
        engine,
    );

    // cc:600-607: if URG -> "  UrgPtr: 0x%X\n" else NewLine
    if f & TH_URG != 0 {
        let urp = u16::from_be(tcph.th_urp);
        let _ = log.print("  UrgPtr: 0x%X\n", &[Arg::U(urp as u64)], now, engine);
    } else {
        let _ = log.putc(b'\n', now, engine);
    }

    // cc:610-614: if (tcph->has_options()) { LogTcpOptions(log, p); NewLine; }
    if tcph.options_len() > 0 {
        // DEV-033: the TCP option printer lands (log_tcp_options_from_hdr).
        // The from-header twin takes the raw TCP header bytes + valid length
        // (cd_tcp.rs:760 the same call shape); the header bytes are the
        // tcph seat itself, valid_tcp_len is the header length.
        let hdr_len = (tcph.off() as usize).min(std::mem::size_of::<crate::protocols::tcp::TCPHdr>());
        let raw = unsafe {
            std::slice::from_raw_parts(
                tcph as *const crate::protocols::tcp::TCPHdr as *const u8,
                hdr_len,
            )
        };
        crate::log::log_text::log_tcp_options_from_hdr(
            log, raw, tcph.off() as u16, now, engine);
        let _ = log.putc(b'\n', now, engine);
    }
}

/// `LogUDPHeader` (ground log_text.cc:626-637).
///
/// Prints "Len: %d\n" = `ntohs(udph->uh_len) - UDP_HEADER_LEN`. Null
/// `ptrs.udph` prints "UDP header truncated\n".
pub fn log_udp_header(
    log: &mut TextLog,
    p: &Packet,
    now: &mut Clock,
    engine: &mut LogEngine,
) {
    // cc:628-632: if (p->ptrs.udph == nullptr) { "UDP header truncated\n"; return; }
    if p.ptrs.udph.is_null() {
        let _ = log.print("UDP header truncated\n", &[], now, engine);
        return;
    }
    let udph = unsafe { &*p.ptrs.udph };
    // cc:635: "Len: %d\n", ntohs(uh_len) - UDP_HEADER_LEN
    const UDP_HEADER_LEN: u64 = 8;
    let len = u16::from_be(udph.uh_len) as u64;
    let payload = len.saturating_sub(UDP_HEADER_LEN);
    let _ = log.print("Len: %d\n", &[Arg::U(payload)], now, engine);
}

/// `LogICMPHeader` (ground log_text.cc:786-...).
///
/// Prints "Type:%d  Code:%d  " then the type-specific tail. The common
/// ECHOREPLY/ECHO ID/Seq legs land; the multi-arm unreach/time-exceeded
/// decode is deferred to a follow-up (it needs the embedded-IP seat). Null
/// `ptrs.icmph` prints "ICMP header truncated\n".
pub fn log_icmp_header(
    log: &mut TextLog,
    p: &Packet,
    now: &mut Clock,
    engine: &mut LogEngine,
) {
    // cc:792-796: if (p->ptrs.icmph == nullptr) { "ICMP header truncated\n"; return; }
    if p.ptrs.icmph.is_null() {
        let _ = log.print("ICMP header truncated\n", &[], now, engine);
        return;
    }
    let icmph = unsafe { &*p.ptrs.icmph };

    // cc:798: "Type:%d  Code:%d  "
    let _ = log.print(
        "Type:%d  Code:%d  ",
        &[Arg::U(icmph.type_ as u64), Arg::U(icmph.code as u64)],
        now,
        engine,
    );

    // Ground icmp4.h: ICMP_ECHOREPLY=0, ICMP_ECHO=8.
    const ICMP_ECHOREPLY: u8 = 0;
    const ICMP_ECHO: u8 = 8;
    match icmph.type_ {
        // cc:801-806: ICMP_ECHOREPLY -> "ID:%d  Seq:%d  " + "ECHO REPLY"
        ICMP_ECHOREPLY => {
            // cc:802-803: ntohs(s_icmp_id), ntohs(s_icmp_seq). Ground
            // icmp4.h:155-156: s_icmp_id/s_icmp_seq = idseq.id/seq — the
            // first 4 union bytes (id @0-1, seq @2-3), big-endian. Rust's
            // simplified ICMPHdr keeps them in `data: [u8; 4]`.
            let id_v = u16::from_be_bytes([icmph.data[0], icmph.data[1]]);
            let seq_v = u16::from_be_bytes([icmph.data[2], icmph.data[3]]);
            let _ = log.print(
                "ID:%d  Seq:%d  ",
                &[Arg::U(id_v as u64), Arg::U(seq_v as u64)],
                now,
                engine,
            );
            let _ = log.print("ECHO REPLY", &[], now, engine);
        }
        // cc:807-: ICMP_ECHO -> "ID:%d  Seq:%d  " + "ECHO"
        ICMP_ECHO => {
            // cc: idseq.id/seq — first 4 union bytes (id @0-1, seq @2-3).
            let id_v = u16::from_be_bytes([icmph.data[0], icmph.data[1]]);
            let seq_v = u16::from_be_bytes([icmph.data[2], icmph.data[3]]);
            let _ = log.print(
                "ID:%d  Seq:%d  ",
                &[Arg::U(id_v as u64), Arg::U(seq_v as u64)],
                now,
                engine,
            );
            let _ = log.print("ECHO", &[], now, engine);
        }
        // DEFERRAL: the DEST_UNREACH / TIME_EXCEEDED / SOURCE_QUENCH /
        // PARAM_PROB / etc. decode arms (cc:808-...) need the embedded-IP
        // seat (LogEmbeddedICMPHeader) which is not landed; they print the
        // bare "Type/Code" head only.
        _ => {}
    }
}

/// `LogIpAddrs` (ground log_text.cc:267-313).
///
/// Prints the source/destination addresses (and ports for TCP/UDP/data) of a
/// packet into the TextLog. Fragment or non-TCP/UDP/data packets print the
/// bare `"%s -> %s"` address form; TCP/UDP/data print `"%s:%d -> %s:%d"` with
/// the source/dest ports. With `conf.obfuscate()` the addresses are rendered
/// through `util_net::obfuscate_ip_to_text` (ground cc:274-283/:296-305);
/// otherwise via `sfip_ntop` (cc:286-288/:308-310).
pub fn log_ip_addrs(
    log: &mut TextLog,
    p: &Packet,
    conf: &SnortConfig,
    now: &mut Clock,
    engine: &mut LogEngine,
) {
    let ip_api = &p.ptrs.ip_api;

    // cc:269: if ( p->is_fragment() || (!is_tcp && !is_udp && !is_data) )
    if p.is_fragment() || (!p.is_tcp() && !p.is_udp() && !p.is_data()) {
        // cc:271: const char* ip_fmt = "%s -> %s";
        let ip_fmt = "%s -> %s";
        let mut src: InetBuf = [0u8; 46];
        let mut dst: InetBuf = [0u8; 46];

        if conf.obfuscate() {
            // cc:276-280: ObfuscateIpToText(src/dst, homenets, obfuscation_net, buf)
            obfuscate_ip_to_text(ip_api.get_src(), &conf.homenet, &conf.obfuscation_net, &mut src);
            obfuscate_ip_to_text(ip_api.get_dst(), &conf.homenet, &conf.obfuscation_net, &mut dst);
            // cc:282: TextLog_Print(log, ip_fmt, src, dst);
            let _ = log.print(
                ip_fmt,
                &[Arg::S(Some(inetbuf_to_str(&src))), Arg::S(Some(inetbuf_to_str(&dst)))],
                now,
                engine,
            );
        } else {
            // cc:286-288: TextLog_Print(log, ip_fmt, sfip_ntop(src), sfip_ntop(dst));
            let _ = log.print(
                ip_fmt,
                &[
                    Arg::S(Some(sfip_ntop_str(ip_api.get_src()).into())),
                    Arg::S(Some(sfip_ntop_str(ip_api.get_dst()).into())),
                ],
                now,
                engine,
            );
        }
    } else {
        // cc:293: const char* ip_fmt = "%s:%d -> %s:%d";
        let ip_fmt = "%s:%d -> %s:%d";
        let mut src: InetBuf = [0u8; 46];
        let mut dst: InetBuf = [0u8; 46];
        let sp = p.ptrs.sp as i64; // cc:304/:309 p->ptrs.sp
        let dp = p.ptrs.dp as i64; // cc:304/:310 p->ptrs.dp

        if conf.obfuscate() {
            // cc:298-302: ObfuscateIpToText(src/dst, homenets, obfuscation_net, buf)
            obfuscate_ip_to_text(ip_api.get_src(), &conf.homenet, &conf.obfuscation_net, &mut src);
            obfuscate_ip_to_text(ip_api.get_dst(), &conf.homenet, &conf.obfuscation_net, &mut dst);
            // cc:304: TextLog_Print(log, ip_fmt, src, sp, dst, dp);
            let _ = log.print(
                ip_fmt,
                &[
                    Arg::S(Some(inetbuf_to_str(&src))),
                    Arg::I(sp),
                    Arg::S(Some(inetbuf_to_str(&dst))),
                    Arg::I(dp),
                ],
                now,
                engine,
            );
        } else {
            // cc:308-310: TextLog_Print(log, ip_fmt, sfip_ntop(src), sp, sfip_ntop(dst), dp);
            let _ = log.print(
                ip_fmt,
                &[
                    Arg::S(Some(sfip_ntop_str(ip_api.get_src()).into())),
                    Arg::I(sp),
                    Arg::S(Some(sfip_ntop_str(ip_api.get_dst()).into())),
                    Arg::I(dp),
                ],
                now,
                engine,
            );
        }
    }
}

/// `LogIPHeader` (ground log_text.cc:319-406).
///
/// Prints the full IP header line for a packet: the addresses (via
/// `log_ip_addrs`), then the protocol name, TTL, TOS, ID, IpLen, DgmLen, the
/// RB/DF/MF flags, the fragment offset, the IP options (IPv4), and the fragment
/// offset/size line. The IPv6 fragment flags/id are a documented deviation
/// (no `IP6Frag` seat — see the section header above).
pub fn log_ip_header(
    log: &mut TextLog,
    p: &Packet,
    conf: &SnortConfig,
    now: &mut Clock,
    engine: &mut LogEngine,
) {
    let ip_api = &p.ptrs.ip_api;

    // cc:321-325: if (!is_ip()) { TextLog_Print(log, "IP header truncated\n"); return; }
    if !ip_api.is_ip() {
        let _ = log.print("IP header truncated\n", &[], now, engine);
        return;
    }

    // cc:327: LogIpAddrs(log, p);
    log_ip_addrs(log, p, conf, now, engine);

    // cc:329-336: if (!output_datalink()) NewLine; else Putc(' ');
    if !conf.output_datalink() {
        let _ = log.putc(b'\n', now, engine); // cc:331 TextLog_NewLine
    } else {
        let _ = log.putc(b' ', now, engine); // cc:335 TextLog_Putc(log, ' ')
    }

    // cc:339-341: is_ip6 / ip4h / frag_off
    let is_ip6 = ip_api.is_ip6();
    let mut frag_off: u16 = 0; // cc:341 uint16_t frag_off;

    if is_ip6 {
        // cc:349-355: the IPv6 arm. DEVIATION: get_inner_ip6_frag() not ported,
        // so the fragment id/RB/MF/offset are skipped (ID:0, no flags) — the
        // same posture as IpApi::off() IPv6 (ip_api.rs:322).
        if let Some(ip6h) = ip_api.get_ip6h() {
            // cc:351: proto = PigPen::get_protocol_name(to_utype(get_ip_proto_next()))
            // NUL-guard: get_protocol_name returns null pre-InitProtoNames (the
            // port's documented deviation vs ground's debug-only assert, log.rs
            // :103-109); CStr::from_ptr(null) is UB, so fall back to a marker.
            let proto = crate::log::log::get_protocol_name(p.get_ip_proto_next());
            let proto_s = proto_name_str(proto);
            // cc:353-355: "%s TTL:%u TOS:0x%X ID:%u IpLen:%u DgmLen:%u"
            //   proto, hop_lim, tos, (ip6_frag? id:0)=0, IP6_HEADER_LEN, len+IP6_HEADER_LEN
            let hop_lim = unsafe { (*ip6h).hop_limit() } as u64;
            let tos = unsafe { (*ip6h).traffic_class() } as u64;
            let dgm_len = (unsafe { (*ip6h).payload_length() } as u64) + 40; // IP6_HEADER_LEN
            let _ = log.print(
                "%s TTL:%u TOS:0x%X ID:%u IpLen:%u DgmLen:%u",
                &[
                    Arg::S(Some(proto_s.into())),
                    Arg::U(hop_lim),
                    Arg::U(tos),
                    Arg::U(0), // ID:0 (no IP6Frag seat)
                    Arg::U(40), // ip::IP6_HEADER_LEN
                    Arg::U(dgm_len),
                ],
                now,
                engine,
            );
        }
        // cc:357-370: if (!ip6_frag) frag_off = 0; else { RB/MF/off } — DEVIATION:
        // no IP6Frag seat, so frag_off stays 0 and no RB/MF is printed.
    } else {
        // cc:372-389: the IPv4 arm.
        if let Some(ip4h) = ip_api.get_ip4h() {
            // cc:374: proto = PigPen::get_protocol_name(to_utype(ip4h->proto()))
            // NUL-guard: see the IPv6 arm above (get_protocol_name null pre-init).
            let proto_num = unsafe { (*ip4h).protocol() };
            let proto = crate::log::log::get_protocol_name(proto_num);
            let proto_s = proto_name_str(proto);
            // cc:376-377: "%s TTL:%u TOS:0x%X ID:%u IpLen:%u DgmLen:%u"
            //   proto, ttl, tos, id, hlen, len
            let ttl = unsafe { (*ip4h).ttl() } as u64;
            let tos = unsafe { (*ip4h).tos() } as u64;
            let id = unsafe { (*ip4h).identification() } as u64;
            let hlen = unsafe { (*ip4h).header_length() } as u64;
            let len = unsafe { (*ip4h).total_length() } as u64;
            let _ = log.print(
                "%s TTL:%u TOS:0x%X ID:%u IpLen:%u DgmLen:%u",
                &[
                    Arg::S(Some(proto_s.into())),
                    Arg::U(ttl),
                    Arg::U(tos),
                    Arg::U(id),
                    Arg::U(hlen),
                    Arg::U(len),
                ],
                now,
                engine,
            );

            // cc:379-388: RB / DF / MF flags + fragment offset.
            if unsafe { (*ip4h).rb() } != 0 {
                let _ = log.write(" RB", -1, now, engine); // cc:380 TextLog_Puts(log, " RB")
            }
            if unsafe { (*ip4h).df() } != 0 {
                let _ = log.write(" DF", -1, now, engine); // cc:383
            }
            if unsafe { (*ip4h).mf() } != 0 {
                let _ = log.write(" MF", -1, now, engine); // cc:386
            }
            frag_off = unsafe { (*ip4h).off() }; // cc:388
        }
    }

    // cc:391: TextLog_NewLine(log);
    let _ = log.putc(b'\n', now, engine);

    // cc:394-398: if (!is_ip6 && ip4h->has_options()) LogIpOptions(log, ip4h, p);
    // Ground cc:397 builds the IpOptionIterator from (ip4h, p) and hands it to
    // LogIpOptions; the Rust port mirrors that (new_from_packet walks the layer
    // table to bound the option window, ipv4_options.rs:150).
    if !is_ip6 {
        if let Some(ip4h) = ip_api.get_ip4h() {
            if unsafe { (*ip4h).has_options() } {
                let options = crate::protocols::ipv4_options::IpOptionIterator::new_from_packet(
                    ip4h as *const u8,
                    p,
                );
                log_ip_options(log, &options, now, engine);
            }
        }
    }

    // cc:401-405: if (p->is_fragment()) "Frag Offset: 0x%04X   Frag Size: 0x%04X\n"
    if p.is_fragment() {
        let _ = log.print(
            "Frag Offset: 0x%04X   Frag Size: 0x%04X\n",
            &[Arg::U(frag_off as u64), Arg::U(unsafe { ip_api.pay_len() } as u64)],
            now,
            engine,
        );
    }
}

/// `LogIpOptions` (ground log_text.cc:170-250) — the IPv4 options printer.
///
/// Ground signature is `LogIpOptions(TextLog*, const ip::IpOptionIterator&
/// options)` — it takes the already-built iterator (cc:397 builds it from
/// (ip4h, p)), NOT the header. Two passes: first count the options (cc:175-181,
/// early-return if zero — "can happen if hlen() > 20, but first option is
/// invalid"), then print `"IP Options (%u) => "` (cc:184) followed by each
/// option. Known codes print a short name + space (cc:188-231); an unknown
/// code prints `"Type %u, Len %u"` then the data bytes as `" |%02X ...| "`
/// (cc:233-245, where op.len includes the code+len bytes but the data does
/// not). A trailing NewLine closes the line (cc:248).
pub fn log_ip_options(
    log: &mut TextLog,
    options: &crate::protocols::ipv4_options::IpOptionIterator,
    now: &mut Clock,
    engine: &mut LogEngine,
) {
    use crate::protocols::ipv4_options::IpoOptionCodes;

    // cc:175-181: count the options; early-return if zero.
    let mut c: u32 = 0;
    for _opt in options.iter() {
        c += 1;
    }
    if c == 0 {
        return;
    }

    // cc:184: TextLog_Print(log, "IP Options (%u) => ", c);
    let _ = log.print("IP Options (%u) => ", &[Arg::U(c as u64)], now, engine);

    // cc:186-247: per-option switch on op.code.
    for op in options.iter() {
        let code = op.code();
        match code {
            x if x == IpoOptionCodes::Rr as u8 => { let _ = log.write("RR ", -1, now, engine); }
            x if x == IpoOptionCodes::Eol as u8 => { let _ = log.write("EOL ", -1, now, engine); }
            x if x == IpoOptionCodes::Nop as u8 => { let _ = log.write("NOP ", -1, now, engine); }
            x if x == IpoOptionCodes::Ts as u8 => { let _ = log.write("TS ", -1, now, engine); }
            x if x == IpoOptionCodes::Esec as u8 => { let _ = log.write("ESEC ", -1, now, engine); }
            x if x == IpoOptionCodes::Security as u8 => { let _ = log.write("SEC ", -1, now, engine); }
            x if x == IpoOptionCodes::Lsrr as u8 || x == IpoOptionCodes::LsrrE as u8 => {
                let _ = log.write("LSRR ", -1, now, engine);
            }
            x if x == IpoOptionCodes::Satid as u8 => { let _ = log.write("SID ", -1, now, engine); }
            x if x == IpoOptionCodes::Ssrr as u8 => { let _ = log.write("SSRR ", -1, now, engine); }
            x if x == IpoOptionCodes::Rtralt as u8 => { let _ = log.write("RTRALT ", -1, now, engine); }
            _ => {
                // cc:233-245: unknown code -> "Type %u, Len %u" + data hex.
                // op.len includes the code+len bytes; the data does not.
                let olen = op.len();
                let _ = log.print(
                    "Type %u, Len %u",
                    &[Arg::U(code as u64), Arg::U(olen as u64)],
                    now,
                    engine,
                );
                if olen <= 2 {
                    continue;
                }
                // cc:240: TextLog_Print(log, " |%02X", op.data[0]);
                let data = op.get_data();
                if !data.is_null() {
                    let d0 = unsafe { *data };
                    let _ = log.print(" |%02X", &[Arg::U(d0 as u64)], now, engine);
                    // cc:242-243: for (j=1, n=op.len-2; j<n; ++j) " %02X"
                    let n = olen as usize - 2;
                    let mut j = 1usize;
                    while j < n {
                        let bj = unsafe { *data.add(j) };
                        let _ = log.print(" %02X", &[Arg::U(bj as u64)], now, engine);
                        j += 1;
                    }
                    // cc:245: TextLog_Print(log, "| ");
                    let _ = log.write("| ", -1, now, engine);
                }
            }
        }
    }
    // cc:248: TextLog_NewLine(log);
    let _ = log.putc(b'\n', now, engine);
}

/// ground: `extract_16_bits` (log_text.cc:445-450) — memcpy + ntohs.
/// The wire bytes are big-endian; on the LE dev host the memcpy reads the
/// bytes reversed, so ntohs swaps them back. Twin: read BE directly.
#[inline]
fn extract_16_bits(data: &[u8]) -> u16 {
    u16::from_be_bytes([data[0], data[1]])
}

/// ground: `extract_32_bits` (log_text.cc:452-457) — memcpy + ntohl.
/// Twin: read BE directly.
#[inline]
fn extract_32_bits(data: &[u8]) -> u32 {
    u32::from_be_bytes([data[0], data[1], data[2], data[3]])
}

/// ground: `LogTcpOptions` (log_text.cc:459-563) — the TCP option printer.
///
/// Two passes exactly like `log_ip_options`: first count the options (cc:465-
/// :471, early-return if zero), then print `"TCP Options (%u) =>"` (cc:473 —
/// NOTE: NO trailing space, unlike the IP printer's `"IP Options (%u) => "`)
/// followed by each option. Known codes print a short name (+ a value for the
/// value-carrying codes); an unknown code prints `" Kind %u, Len %u"` then the
/// data bytes as `" |%02X ...|"` (cc:537-:561 — NOTE: trailing `"|"`, NO
/// trailing space, and NO trailing NewLine, unlike the IP printer).
///
/// `opt.data` in ground is the inline `data[40]` of the packed `TcpOption`
/// overlay (tcp_options.h:98-110); the twin walks the raw segment bytes and
/// slices the data after the code+len header (the same semantics as
/// `TcpOption::get_data()` — null when `code <= 1` or `len < 2`).
pub fn log_tcp_options(
    log: &mut TextLog,
    options: &crate::protocols::tcp_options::TcpOptIterator,
    now: &mut Clock,
    engine: &mut LogEngine,
) {
    use crate::protocols::tcp_options::TcpOptCode;

    // cc:465-:471: first pass — count the options; early-return on zero.
    // The raw walk is bounded by the iterator's end_ptr; ground's LogTcpOptions
    // has NO OPT_TRUNC/OPT_BADLEN check here (those are decode-path sentinels,
    // cd_tcp.cc:458-:464, not produced by this raw overlay walk). The loop
    // stops at end_ptr and on the EOL sentinel (TcpOption::next returns a null
    // window for len < 2, which `equals(&e)` never matches but the ptr bound
    // does — see the `o.ptr.is_null()` guard below).
    let mut c = 0;
    {
        let mut o = options.begin();
        let e = options.end();
        while !o.equals(&e) && !o.is_null() {
            c += 1;
            o = o.next();
        }
    }
    if c == 0 {
        return;
    }

    // cc:473: TextLog_Print(log, "TCP Options (%u) =>", c);  (NO trailing space)
    let _ = log.print("TCP Options (%u) =>", &[Arg::U(c as u64)], now, engine);

    // cc:475-:562: the walk.
    {
        let mut o = options.begin();
        let e = options.end();
        while !o.equals(&e) && !o.is_null() {
            let code = o.code();
            let len = o.get_len();

            // The data slice after the code+len header. get_data() is null for
            // code <= 1 or len < 2; the value-carrying arms below guard on len.
            let data = if code as u8 <= 1 || len < 2 {
                &[][..]
            } else {
                o.data_slice()
            };

            // ground matches on the TcpOptCode enum; convert the raw byte.
            // Codes 0..=13 map to the enum; anything else is ground's default
            // arm (Kind/Len + hex). The conversion is exhaustive over 0..=13 so
            // there is no sentinel collision.
            if code <= 13 {
                let code_enum = match code {
                    0 => TcpOptCode::Eol,
                    1 => TcpOptCode::Nop,
                    2 => TcpOptCode::Maxseg,
                    3 => TcpOptCode::Wscale,
                    4 => TcpOptCode::Sackok,
                    5 => TcpOptCode::Sack,
                    6 => TcpOptCode::Echo,
                    7 => TcpOptCode::Echoreply,
                    8 => TcpOptCode::Timestamp,
                    9 => TcpOptCode::PartialPerm,
                    10 => TcpOptCode::PartialSvc,
                    11 => TcpOptCode::Cc,
                    12 => TcpOptCode::CcNew,
                    _ => TcpOptCode::CcEcho, // 13
                };
                match code_enum {
                    // cc:477-:479: MAXSEG -> " MSS: %u"
                    TcpOptCode::Maxseg => {
                        let val = if len >= 2 { extract_16_bits(data) } else { 0 };
                        let _ = log.print(" MSS: %u", &[Arg::U(val as u64)], now, engine);
                    }
                    // cc:480-:481: EOL -> " EOL"
                    TcpOptCode::Eol => {
                        let _ = log.write(" EOL", -1, now, engine);
                    }
                    // cc:482-:483: NOP -> " NOP"
                    TcpOptCode::Nop => {
                        let _ = log.write(" NOP", -1, now, engine);
                    }
                    // cc:484-:486: WSCALE -> " WS: %u" (data[0] = the shift byte)
                    TcpOptCode::Wscale => {
                        let val = if !data.is_empty() { data[0] as u64 } else { 0 };
                        let _ = log.print(" WS: %u", &[Arg::U(val)], now, engine);
                    }
                    // cc:487-:500: SACK -> " Sack: %u@%u" (two 16-bit halves)
                    TcpOptCode::Sack => {
                        let (val1, val2) = if len >= 4 {
                            (extract_16_bits(data) as u64, extract_16_bits(&data[2..]) as u64)
                        } else if len >= 2 {
                            (extract_16_bits(data) as u64, 0)
                        } else {
                            (0, 0)
                        };
                        let _ = log.print(" Sack: %u@%u", &[Arg::U(val1), Arg::U(val2)], now, engine);
                    }
                    // cc:501-:503: SACKOK -> " SackOK " (trailing space)
                    TcpOptCode::Sackok => {
                        let _ = log.write(" SackOK ", -1, now, engine);
                    }
                    // cc:523-:525: ECHO -> " Echo: %u" (extract_32_bits, no guard)
                    TcpOptCode::Echo => {
                        let val = extract_32_bits(data) as u64;
                        let _ = log.print(" Echo: %u", &[Arg::U(val)], now, engine);
                    }
                    // cc:527-:529: ECHOREPLY -> " Echo Rep: %u" (extract_32_bits)
                    TcpOptCode::Echoreply => {
                        let val = extract_32_bits(data) as u64;
                        let _ = log.print(" Echo Rep: %u", &[Arg::U(val)], now, engine);
                    }
                    // cc:510-:513: TIMESTAMP -> " TS: %u %u" (two 32-bit words)
                    TcpOptCode::Timestamp => {
                        let (tsval, tsecr) = if data.len() >= 8 {
                            (extract_32_bits(data) as u64, extract_32_bits(&data[4..]) as u64)
                        } else {
                            (0, 0)
                        };
                        let _ = log.print(" TS: %u %u", &[Arg::U(tsval), Arg::U(tsecr)], now, engine);
                    }
                    // cc:536-:538: CC -> " CC %u" (extract_32_bits, no guard)
                    TcpOptCode::Cc => {
                        let val = extract_32_bits(data) as u64;
                        let _ = log.print(" CC %u", &[Arg::U(val)], now, engine);
                    }
                    // cc:540-:542: CC_NEW -> " CCNEW: %u" (extract_32_bits)
                    TcpOptCode::CcNew => {
                        let val = extract_32_bits(data) as u64;
                        let _ = log.print(" CCNEW: %u", &[Arg::U(val)], now, engine);
                    }
                    // cc:544-:546: CC_ECHO -> " CCECHO: %u" (extract_32_bits)
                    TcpOptCode::CcEcho => {
                        let val = extract_32_bits(data) as u64;
                        let _ = log.print(" CCECHO: %u", &[Arg::U(val)], now, engine);
                    }
                    // PartialPerm / PartialSvc have no ground LogTcpOptions arm;
                    // they fall to ground's default (Kind/Len + hex). Twin: same.
                    _ => {
                        log_tcp_opt_default(log, code, len, data, now, engine);
                    }
                }
            } else {
                // cc:523-:561: default -> " Kind %u, Len %u" + " |%02X ...|"
                log_tcp_opt_default(log, code, len, data, now, engine);
            }

            o = o.next();
        }
    }
    // NOTE: NO trailing NewLine (cc:563 ends the function — unlike the IP printer).
}

/// ground: `LogTcpOptions` default arm (log_text.cc:537-561) — an unknown TCP
/// option prints `" Kind %u, Len %u"`, then (when `len > 2`) the data bytes as
/// `" |%02X ...|"` (trailing `"|"`, NO trailing space, NO trailing NewLine).
fn log_tcp_opt_default(
    log: &mut TextLog,
    code: u8,
    len: u8,
    data: &[u8],
    now: &mut Clock,
    engine: &mut LogEngine,
) {
    let _ = log.print(" Kind %u, Len %u", &[Arg::U(code as u64), Arg::U(len as u64)], now, engine);
    if len <= 2 || data.is_empty() {
        return;
    }
    // data[0]
    let _ = log.print(" |%02X", &[Arg::U(data[0] as u64)], now, engine);
    // data[1 .. len-2]
    let n = data.len();
    let mut j = 1;
    while j < n.saturating_sub(2) {
        let _ = log.print(" %02X", &[Arg::U(data[j] as u64)], now, engine);
        j += 1;
    }
    let _ = log.write("|", -1, now, engine);
}

/// ground: `LogTcpOptions(TextLog*, const TCPHdr*, uint16_t)` (log_text.cc:565-
/// :569) — the from-header wrapper. Builds a `TcpOptIterator` over the raw TCP
/// segment bounded by `valid_tcp_len` and hands it to `log_tcp_options`.
pub fn log_tcp_options_from_hdr(
    log: &mut TextLog,
    tcph: &[u8],
    valid_tcp_len: u16,
    now: &mut Clock,
    engine: &mut LogEngine,
) {
    let iter = crate::protocols::tcp_options::TcpOptIterator::new_with_len(tcph.as_ptr(), valid_tcp_len);
    log_tcp_options(log, &iter, now, engine);
}


// ============================================================================
// ============================================================================
// DEV-033 layer 5 — LogNetData (ground log_text.cc:1160-1238).
//
// The payload hex/ASCII dump. Called from CodecLogger::log when
// `p->dsize && conf->output_app_data()` (log_codecs.cc:144-145).
//
// CONF SOURCE DEVIATION (documented, same as lever H): ground reads
// `SnortConfig::get_conf()->output_wide_hex()` and
// `p->context->conf->verbose_byte_dump()`. The Rust port takes an explicit
// `&SnortConfig` (the house idiom). The caller resolves it.
//
// OBFUSCATION DEFERRAL (documented): ground's `obfuscate()` arm (cc:1122-1158)
// is NOT ported. The `ip_ob_start`/`ip_ob_end` range is always (-1, -1), so
// no bytes are masked. This matches the ground behavior when obfuscation is
// off (the default), which is the only path exercised by the oracle.
//
// INS_NAME DEFERRAL (documented): ground defaults ins_name to
// `p->flow->gadget->get_name()` or `"snort"`. The Rust port takes ins_name as
// an explicit `&str` parameter; the caller passes `"snort"` (the default).
// ============================================================================

use crate::protocols::packet::{PKT_PSEUDO, PseudoPacketType};

/// ground: `struct HexAsciiLayout` (log_text.cc:1093-1104).
#[derive(Clone, Copy)]
struct HexAsciiLayout {
    bytes_per_frame: usize,
    frame_break: usize,
    break_text: bool,
    offset_fmt: &'static str,
    offset_hdr: &'static str,
    separator: &'static str,
    padding: &'static str,
}

/// ground: `hal_std` (log_text.cc:1106-1112).
const HAL_STD: HexAsciiLayout = HexAsciiLayout {
    bytes_per_frame: 16,
    frame_break: 7,
    break_text: true,
    offset_fmt: "%04.4X  ",
    offset_hdr: "- -   ",
    separator: "- - - - - - - - - - - -  - - - - - - - - - - - -  - - - - - - - - -",
    padding: "                                                 ",
};

/// ground: `hal_wide` (log_text.cc:1114-1120).
const HAL_WIDE: HexAsciiLayout = HexAsciiLayout {
    bytes_per_frame: 20,
    frame_break: 9,
    break_text: false,
    offset_fmt: "%5u  ",
    offset_hdr: "- - -  ",
    separator: "- - - - - - - - - - - - - - -  - - - - - - - - - - - - - - -  - - - - -  - - - - -",
    padding: "                                                             ",
};

/// ground: `Packet::get_pseudo_type()` (packet.cc:200-229).
/// Returns the pseudo-packet type name string.
fn get_pseudo_type(p: &Packet) -> &'static str {
    if p.packet_flags & PKT_PSEUDO == 0 {
        return "raw";
    }
    match p.pseudo_type {
        PseudoPacketType::Ip => "stream_ip",
        PseudoPacketType::Tcp => "stream_tcp",
        PseudoPacketType::UdpQuic => "stream_user",
        PseudoPacketType::User => "stream_user",
        PseudoPacketType::DceSeg => "dce2_rpc_deseg",
        PseudoPacketType::DceFrag => "dce2_rpc_defrag",
        PseudoPacketType::SmbSeg => "dce2_smb_deseg",
        PseudoPacketType::SmbTrans => "dce2_smb_transact",
        _ => "other",
    }
}

/// ground: `obfuscate` (log_text.cc:1122-1158).
///
/// Computes the byte range [ip_ob_start, ip_ob_end) within the payload `data`
/// that should be masked when `-B` obfuscation is enabled. The range covers the
/// source + destination address fields of the first IPv4/IPv6 layer found in the
/// packet's layer chain.
///
/// ```text
/// static void obfuscate(Packet* p, const uint8_t* data, int& ip_ob_start, int& ip_ob_end)
/// {
///     assert(p);
///     ip_ob_start = ip_ob_end = -1;
///     if ( !p->context->conf->obfuscate() )
///         return;
///     const ProtocolIndex ipv4_idx = PacketManager::proto_idx(ProtocolId::IPIP);
///     const ProtocolIndex ipv6_idx = PacketManager::proto_idx(ProtocolId::IPV6);
///     unsigned num_layers = p->num_layers;
///     ProtocolIndex lyr_idx = 0;
///     unsigned i;
///     for ( i = 0; i < num_layers; i++ )
///     {
///         lyr_idx = PacketManager::proto_idx(p->layers[i].prot_id);
///         if ( lyr_idx == ipv4_idx || lyr_idx == ipv6_idx)
///         {
///             if (p->layers[i].length && p->layers[i].start)
///                 break;
///         }
///     }
///     int ip_start = p->layers[i].start - data;
///     if (ip_start > 0 )
///     {
///         ip_ob_start = ip_start + 10;
///         if (lyr_idx == ipv4_idx)
///             ip_ob_end = ip_ob_start + 2 + 2*(sizeof(struct in_addr));
///         else
///             ip_ob_end = ip_ob_start + 2 + 2*(sizeof(struct in6_addr));
///     }
/// }
/// ```
///
/// Returns `(ip_ob_start, ip_ob_end)`; `(-1, -1)` means "no masking".
///
/// RUST NOTES:
/// - `data` is the payload slice; the ground's `p->layers[i].start - data` is
///   pointer arithmetic giving the layer's byte offset WITHIN the payload. The
///   Rust twin computes it with `pointer::offset_from` on raw pointers.
/// - The `+10` offset is the ground's hard-coded Ethernet(14) + IPv4-header
///   prefix to the source-address field; ground does not generalize it (no
///   comment), so the Rust twin reproduces the constant verbatim.
/// - `sizeof(struct in_addr)` = 4, `sizeof(struct in6_addr)` = 16.
/// - GROUND SAFETY NOTE: when no layer matches, the ground loop leaves
///   `i == num_layers` and then reads `p->layers[i]` (one-past-the-end). The Rust
///   twin guards `i < num_layers` and returns `(-1, -1)` in that case — a
///   documented DEVIATION that avoids UB while preserving the observable
///   behavior (no match => no masking, which is what the ground's garbage read
///   would effectively produce for a well-formed packet).
pub fn obfuscate(p: &Packet, data: &[u8], conf: &SnortConfig) -> (i32, i32) {
    // cc:1125: ip_ob_start = ip_ob_end = -1;
    let mut ip_ob_start: i32 = -1;
    let mut ip_ob_end: i32 = -1;

    // cc:1127-1128: if ( !p->context->conf->obfuscate() ) return;
    if !conf.obfuscate() {
        return (ip_ob_start, ip_ob_end);
    }

    // cc:1130-1131: the ipv4/ipv6 codec indices.
    let ipv4_idx = crate::protocols::packet_manager::PacketManager::proto_idx(
        crate::framework::codec::protocol_id::IPIP,
    );
    let ipv6_idx = crate::protocols::packet_manager::PacketManager::proto_idx(
        crate::framework::codec::protocol_id::IPV6,
    );

    let num_layers = p.num_layers as usize;
    let mut lyr_idx: u8 = 0;
    let mut i: usize = 0;

    // cc:1136-1147: walk the layer chain for the first IP layer with a body.
    while i < num_layers {
        let lyr = unsafe { &*p.layers.add(i) };
        lyr_idx = crate::protocols::packet_manager::PacketManager::proto_idx(lyr.prot_id as u16);
        if lyr_idx == ipv4_idx || lyr_idx == ipv6_idx {
            if lyr.length != 0 && !lyr.start.is_null() {
                break;
            }
        }
        i += 1;
    }

    // DEVIATION: the ground reads p->layers[i] even when i == num_layers (no match).
    // The Rust twin guards and returns (-1,-1) — see the doc note above.
    if i >= num_layers {
        return (ip_ob_start, ip_ob_end);
    }

    // cc:1149: int ip_start = p->layers[i].start - data;
    let lyr = unsafe { &*p.layers.add(i) };
    if lyr.start.is_null() || data.is_empty() {
        return (ip_ob_start, ip_ob_end);
    }
    // SAFETY: lyr.start points into the same packet buffer that `data` is a slice
    // of (the layer chain is built from the packet's owned buffer in
    // packet_manager.rs push_layer). offset_from is only valid when both pointers
    // address the same allocation; for a non-Ethernet or malformed capture the
    // layer could live outside `data`, in which case we bail to (-1,-1).
    let ip_start = unsafe {
        let diff = (lyr.start as *const u8).offset_from(data.as_ptr());
        if diff < 0 || diff as usize > data.len() {
            -1
        } else {
            diff as i32
        }
    };

    // cc:1151-1157: if (ip_start > 0) { ... }
    if ip_start > 0 {
        ip_ob_start = ip_start + 10;
        if lyr_idx == ipv4_idx {
            // cc:1154: ip_ob_end = ip_ob_start + 2 + 2*sizeof(struct in_addr);
            ip_ob_end = ip_ob_start + 2 + 2 * 4; // sizeof(in_addr) = 4
        } else {
            // cc:1156: ip_ob_end = ip_ob_start + 2 + 2*sizeof(struct in6_addr);
            ip_ob_end = ip_ob_start + 2 + 2 * 16; // sizeof(in6_addr) = 16
        }
    }

    (ip_ob_start, ip_ob_end)
}

/// ground: `LogNetData` (log_text.cc:1160-1238).
///
/// Dumps the payload as hex + ASCII frames. The `data` slice is the PAYLOAD
/// (past all headers), not the full frame. The caller computes it as
/// `&p.data[payload_offset..payload_offset + p.dsize]`.
///
/// `buf_name`: if None, uses `get_pseudo_type(p)` and enables obfuscation
/// (deferred — always (-1,-1) in this port). If Some, the caller provides the
/// name and obfuscation is disabled.
///
/// `ins_name`: the instance/gadget name. Ground defaults to
/// `p->flow->gadget->get_name()` or `"snort"`; the Rust caller passes it
/// explicitly (the dev-phase default is `"snort"`).
pub fn log_net_data(
    log: &mut TextLog,
    data: &[u8],
    p: &Packet,
    conf: &SnortConfig,
    buf_name: Option<&str>,
    ins_name: &str,
    now: &mut Clock,
    engine: &mut LogEngine,
) {
    let len = data.len();
    // cc:1163-1164: if ( !len ) return;
    if len == 0 {
        return;
    }

    // cc:1168-1175: obfuscation range + buf_name.
    // ground LogNetData:
    //   int ip_ob_start, ip_ob_end;
    //   if ( buf_name )
    //       ip_ob_start = ip_ob_end = -1;
    //   else
    //   {
    //       obfuscate(p, data, ip_ob_start, ip_ob_end);
    //       buf_name = p->get_pseudo_type();
    //   }
    // DEV-034 (Phase 1): obfuscate() is now ported (log_text.rs, above). When the
    // caller supplies a buf_name the range stays (-1,-1) (ground's explicit arm);
    // otherwise obfuscate() computes the [start, end) masking window from the
    // packet's layer chain (gated on conf.obfuscate()).
    let (ip_ob_start, ip_ob_end): (i32, i32) = if buf_name.is_some() {
        (-1, -1)
    } else {
        obfuscate(p, data, conf)
    };
    let buf_name: &str = match buf_name {
        Some(name) => name,
        None => get_pseudo_type(p),
    };

    // cc:1177: layout selection.
    let hal = if conf.output_wide_hex() { HAL_WIDE } else { HAL_STD };

    // cc:1178: offset header (only when verbose_byte_dump is on).
    let hdr_off = if conf.verbose_byte_dump() { hal.offset_hdr } else { "" };

    // cc:1180-1181: header line "\n%s.%s[%u]:\n".
    let _ = log.print(
        "\n%s.%s[%d]:\n",
        &[
            Arg::S(Some(ins_name.into())),
            Arg::S(Some(buf_name.into())),
            Arg::U(len as u64),
        ],
        now,
        engine,
    );

    // cc:1182: separator line "%s%s\n".
    let _ = log.print(
        "%s%s\n",
        &[
            Arg::S(Some(hdr_off.into())),
            Arg::S(Some(hal.separator.into())),
        ],
        now,
        engine,
    );

    // cc:1184-1235: frame loop.
    let mut offset: i32 = 0;
    let mut pb_idx: usize = 0;

    while pb_idx < len {
        // cc:1188-1192: optional offset prefix.
        if conf.verbose_byte_dump() {
            let _ = log.print(hal.offset_fmt, &[Arg::I(offset as i64)], now, engine);
            offset += hal.bytes_per_frame as i32;
        }

        // cc:1197-1205: hex bytes.
        let mut byte_pos: usize = 0;
        let mut i: usize = 0;
        while i < hal.bytes_per_frame && pb_idx + i < len {
            let b = data[pb_idx + i];
            if (byte_pos as i32) >= ip_ob_start && (byte_pos as i32) < ip_ob_end {
                // DEFERRAL: obfuscation arm — never fires (range is (-1,-1)).
                let _ = log.quote("XX ", now, engine);
            } else {
                let _ = log.print("%02X ", &[Arg::U(b as u64)], now, engine);
            }
            if i == hal.frame_break {
                let _ = log.putc(b' ' as u8, now, engine);
            }
            i += 1;
            byte_pos += 1;
        }

        // cc:1209-1210: padding past end of frame.
        let fb = if i > 0 && i < hal.frame_break { 1 } else { 0 };
        let pad_start = (3 * i).saturating_sub(fb);
        let pad_slice = &hal.padding.as_bytes()[pad_start..];
        let pad_str = std::str::from_utf8(pad_slice).unwrap_or("");
        let _ = log.write(pad_str, pad_str.len() as i64, now, engine);

        // cc:1214-1228: ASCII chars.
        let mut char_pos: usize = 0;
        let mut j: usize = 0;
        while j < hal.bytes_per_frame && pb_idx + j < len {
            let b = data[pb_idx + j];
            if (char_pos as i32) >= ip_ob_start && (char_pos as i32) < ip_ob_end {
                // DEFERRAL: obfuscation arm — never fires.
                let _ = log.putc(b'X' as u8, now, engine);
            } else if b > 0x1F && b < 0x7F {
                let _ = log.putc(b, now, engine);
            } else {
                let _ = log.putc(b'.' as u8, now, engine);
            }
            if j == hal.frame_break && hal.break_text {
                let _ = log.putc(b' ' as u8, now, engine);
            }
            j += 1;
            char_pos += 1;
        }

        pb_idx += hal.bytes_per_frame;
        let _ = log.putc(b'\n' as u8, now, engine);
    }

    // cc:1237: closing separator.
    let _ = log.print(
        "%s%s\n",
        &[
            Arg::S(Some(hdr_off.into())),
            Arg::S(Some(hal.separator.into())),
        ],
        now,
        engine,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A trivial clock for tests: returns a fixed incrementing value.
    fn test_clock() -> Clock {
        let mut t: u64 = 0;
        Box::new(move || {
            t += 1;
            t
        })
    }

    /// log_char_data (ground: log_text.cc:1056-1088) — printable bytes pass
    /// through, non-printable become '.'.
    #[test]
    fn log_char_data_printable_passthrough() {
        let mut log = TextLog::for_test(4096);
        let mut now = test_clock();
        let mut eng = LogEngine::default();
        log_char_data(&mut log, b"HELLO", &mut now, &mut eng);
        // Tail slam: ' ' + '\n' + ' ' (cc:1084-1087).
        let s = std::str::from_utf8(log.test_bytes()).unwrap();
        assert_eq!(s, "HELLO \n ");
    }

    /// Non-printable bytes become '.' (cc:1064-1073).
    #[test]
    fn log_char_data_nonprintable_dot() {
        let mut log = TextLog::for_test(4096);
        let mut now = test_clock();
        let mut eng = LogEngine::default();
        // 0x00 (nul) and 0x1F are NOT printable (>0x1F required); 0x20 (space)
        // IS printable (>0x1F && <0x7F); 0x7F (del) is NOT printable (<0x7F required).
        log_char_data(&mut log, &[0x00, 0x1F, 0x20, 0x7F], &mut now, &mut eng);
        let s = std::str::from_utf8(log.test_bytes()).unwrap();
        // 0x00 -> '.', 0x1F -> '.', 0x20 -> ' ' (printable), 0x7F -> '.', then tail " \n ".
        assert_eq!(s, ".. . \n ");
    }

    /// Boundary: 0x20 (space) printable, 0x1F not, 0x7E printable, 0x7F not.
    #[test]
    fn log_char_data_boundaries() {
        let mut log = TextLog::for_test(4096);
        let mut now = test_clock();
        let mut eng = LogEngine::default();
        log_char_data(&mut log, &[0x1F, 0x20, 0x7E, 0x7F], &mut now, &mut eng);
        let s = std::str::from_utf8(log.test_bytes()).unwrap();
        // 0x1F -> '.', 0x20 -> ' ', 0x7E -> '~', 0x7F -> '.', then tail.
        assert_eq!(s, ". ~. \n ");
    }

    /// 64-byte line break (cc:1075-1079): every 64 bytes inserts ' ' + '\n'.
    #[test]
    fn log_char_data_64_byte_line_break() {
        let mut log = TextLog::for_test(4096);
        let mut now = test_clock();
        let mut eng = LogEngine::default();
        // 64 'A's -> one line break after the 64th, then the tail slam.
        log_char_data(&mut log, &[b'A'; 64], &mut now, &mut eng);
        let s = std::str::from_utf8(log.test_bytes()).unwrap();
        // 64 A's, then ' ' + '\n' (line break), then tail ' ' + '\n' + ' '.
        assert_eq!(s, format!("{} \n \n ", "A".repeat(64)));
    }

    /// 128 bytes -> two line breaks (cc:1075-1079 fires at 64 and 128).
    #[test]
    fn log_char_data_128_byte_two_breaks() {
        let mut log = TextLog::for_test(4096);
        let mut now = test_clock();
        let mut eng = LogEngine::default();
        log_char_data(&mut log, &[b'B'; 128], &mut now, &mut eng);
        let s = std::str::from_utf8(log.test_bytes()).unwrap();
        // Ground trace (cc:1064-1087): 64 B's, then line-break ' ' + '\n'
        // (the space comes AFTER the 64th byte), then 64 B's, then the tail
        // ' ' + '\n' + ' '. So: 64B + " \n" + 64B + " \n \n " — the middle
        // block has NO leading space.
        let expected = format!("{} \n{} \n \n ", "B".repeat(64), "B".repeat(64));
        assert_eq!(s, expected);
    }

    /// Empty input (cc:1057-1058 guard): writes nothing (not even the tail).
    #[test]
    fn log_char_data_empty_noop() {
        let mut log = TextLog::for_test(4096);
        let mut now = test_clock();
        let mut eng = LogEngine::default();
        log_char_data(&mut log, b"", &mut now, &mut eng);
        assert_eq!(log.test_pos(), 0, "empty input writes nothing");
    }

    // ---- Tier 2 lever H: LogIpAddrs / LogIPHeader / LogIpOptions ----

    use crate::main::snort_configp::SnortConfig;
    use crate::protocols::ipv4::Ipv4;
    use crate::framework::decode_data::PktType;

    /// Build a 20-byte wire-order IPv4 header with the given fields.
    /// `saddr`/`daddr` are the RAW WIRE bytes (e.g. [192,168,1,1] for
    /// 192.168.1.1); they are stored into the Ipv4 seat exactly as the live
    /// decode adapter does (codec_manager.rs:319 casts raw wire bytes to the
    /// Ipv4 seat, so `saddr` is the wire word reinterpreted as a host u32).
    /// `set_ip4` then recovers the wire order via `to_ne_bytes()`, so the
    /// seat must hold the wire bytes via `from_ne_bytes`, NOT `from_be_bytes`.
    /// `frag_off` is the RAW big-endian flags+offset word (as it sits on the
    /// wire), matching the Ipv4 seat's storage.
    /// `id` is the RAW wire id word (e.g. 0x1234 on the wire is stored via
    /// `from_ne_bytes([0x12,0x34])` so `identification()`'s `from_be` recovers
    /// 0x1234); `frag_off_be`/`tot_len` are likewise stored via `to_be()` so
    /// the accessors' `from_be`/`to_be` round-trip. See the live-decode note
    /// above: the seat holds wire bytes, accessors convert to host order.
    fn mk_ipv4(ttl: u8, proto: u8, saddr: [u8; 4], daddr: [u8; 4], frag_off_be: u16, id: [u8; 2]) -> Ipv4 {
        Ipv4 {
            version: 4,
            ihl: 5, // 20-byte header, no options
            tos: 0,
            tot_len: 40u16.to_be(),
            id: u16::from_ne_bytes(id),
            frag_off: frag_off_be,
            ttl,
            protocol: proto,
            check: 0,
            saddr: u32::from_ne_bytes(saddr),
            daddr: u32::from_ne_bytes(daddr),
        }
    }

    /// log_ip_addrs (ground cc:267-313): a TCP packet prints the
    /// "%s:%d -> %s:%d" form with the source/dest ports (non-obfuscated).
    #[test]
    fn log_ip_addrs_tcp_ports() {
        let mut p = crate::protocols::packet::Packet::new(vec![0u8; 60], 1); // DLT_EN10MB
        let ipv4 = mk_ipv4(64, 6, [10, 0, 0, 1], [10, 0, 0, 2], 0x4000u16.to_be(), [0, 0]);
        unsafe { p.ptrs.ip_api.set_ip4(&ipv4 as *const Ipv4); }
        p.ptrs.set_pkt_type(PktType::Tcp);
        p.ptrs.sp = 1234;
        p.ptrs.dp = 80;

        let conf = SnortConfig::default();
        let mut log = TextLog::for_test(4096);
        let mut now = test_clock();
        let mut eng = LogEngine::default();
        log_ip_addrs(&mut log, &p, &conf, &mut now, &mut eng);
        let s = std::str::from_utf8(log.test_bytes()).unwrap();
        // 10.0.0.1:1234 -> 10.0.0.2:80
        assert_eq!(s, "10.0.0.1:1234 -> 10.0.0.2:80", "tcp addr:port form, got {s:?}");
    }

    /// log_ip_addrs (ground cc:269-288): a non-TCP/UDP/data packet (e.g. ICMP)
    /// prints the bare "%s -> %s" address form.
    #[test]
    fn log_ip_addrs_bare_form() {
        let mut p = crate::protocols::packet::Packet::new(vec![0u8; 60], 1);
        let ipv4 = mk_ipv4(64, 1, [192, 168, 1, 1], [192, 168, 1, 2], 0, [0, 0]);
        unsafe { p.ptrs.ip_api.set_ip4(&ipv4 as *const Ipv4); }
        // PktType::None -> not tcp/udp/data -> bare form (cc:269).
        p.ptrs.set_pkt_type(PktType::None);

        let conf = SnortConfig::default();
        let mut log = TextLog::for_test(4096);
        let mut now = test_clock();
        let mut eng = LogEngine::default();
        log_ip_addrs(&mut log, &p, &conf, &mut now, &mut eng);
        let s = std::str::from_utf8(log.test_bytes()).unwrap();
        assert_eq!(s, "192.168.1.1 -> 192.168.1.2", "bare addr form, got {s:?}");
    }

    /// log_ip_header (ground cc:319-406): IPv4 with the DF flag set prints the
    /// protocol name, TTL, TOS, ID, IpLen, DgmLen, then " DF".
    #[test]
    fn log_ip_header_ipv4_df() {
        let mut p = crate::protocols::packet::Packet::new(vec![0u8; 60], 1);
        // DF bit = 0x4000 in the wire frag_off word. ID wire bytes 0x12,0x34 -> 0x1234 = 4660.
        let ipv4 = mk_ipv4(64, 6, [10, 0, 0, 1], [10, 0, 0, 2], 0x4000u16.to_be(), [0x12, 0x34]);
        unsafe { p.ptrs.ip_api.set_ip4(&ipv4 as *const Ipv4); }
        p.ptrs.set_pkt_type(PktType::Tcp);
        p.ptrs.sp = 1234;
        p.ptrs.dp = 80;

        let conf = SnortConfig::default();
        let mut log = TextLog::for_test(4096);
        let mut now = test_clock();
        let mut eng = LogEngine::default();
        // Init the proto-name table so the header prints the real "tcp" name
        // (ground inits it at snort.cc:117 before any log; idempotent here).
        crate::log::log::InitProtoNames();
        log_ip_header(&mut log, &p, &conf, &mut now, &mut eng);
        let s = std::str::from_utf8(log.test_bytes()).unwrap();
        // Address line + newline (output_datalink false), then the header line.
        assert!(s.starts_with("10.0.0.1:1234 -> 10.0.0.2:80\n"), "addr line, got {s:?}");
        // Header line: proto(TCP) TTL:64 TOS:0x0 ID:4660 IpLen:20 DgmLen:40 DF
        // (ground uppercases proto names via toupper, log.cc:121.)
        assert!(s.contains("TCP TTL:64 TOS:0x0 ID:4660 IpLen:20 DgmLen:40"), "header fields, got {s:?}");
        assert!(s.contains(" DF"), "DF flag printed, got {s:?}");
    }

    /// log_ip_header (ground cc:321-325): a non-IP packet prints
    /// "IP header truncated\n" and returns.
    #[test]
    fn log_ip_header_truncated() {
        let mut p = crate::protocols::packet::Packet::new(vec![0u8; 60], 1);
        // No set_ip4 -> ip_api.is_ip() false.
        let conf = SnortConfig::default();
        let mut log = TextLog::for_test(4096);
        let mut now = test_clock();
        let mut eng = LogEngine::default();
        log_ip_header(&mut log, &p, &conf, &mut now, &mut eng);
        let s = std::str::from_utf8(log.test_bytes()).unwrap();
        assert_eq!(s, "IP header truncated\n", "truncated guard, got {s:?}");
    }

    /// The new Ipv4 accessors (ipv4.rs rb/df/mf/off/off_w_flags/has_options)
    /// match the ground wire-order semantics (ipv4.h:77-110).
    #[test]
    fn ipv4_flag_accessors_wire_order() {
        // frag_off wire word 0x2FF0 = RB(0x8000)? no: 0x2FF0 & 0x8000 = 0.
        // Use 0xB000: RB(0x8000)=yes, DF(0x4000)? 0xB000&0x4000=0... pick 0xE000:
        // RB=0x8000 yes, DF=0x4000 yes, MF=0x2000 yes, off=0 (0xE000 & 0x1FFF = 0).
        let hdr = Ipv4 {
            version: 4, ihl: 5, tos: 0, tot_len: 40u16.to_be(), id: 0,
            frag_off: 0xE000u16.to_be(), ttl: 64, protocol: 6, check: 0,
            saddr: 0, daddr: 0,
        };
        assert_eq!(hdr.rb(), 0x8000);
        assert_eq!(hdr.df(), 0x4000);
        assert_eq!(hdr.mf(), 0x2000);
        assert_eq!(hdr.off(), 0);
        assert_eq!(hdr.off_w_flags(), 0xE000);
        assert!(!hdr.has_options()); // ihl 5 -> hlen 20, not > 20

        // A 24-byte header (ihl 6) has options.
        let hdr2 = Ipv4 { ihl: 6, ..hdr };
        assert!(hdr2.has_options());

        // Offset word 0x0064 -> off = (0x64 & 0x1FFF) << 3 = 100 << 3 = 800.
        let hdr3 = Ipv4 { frag_off: 0x0064u16.to_be(), ..hdr };
        assert_eq!(hdr3.off(), 800);
    }

    /// ground oracle (ground_L_dump_d_full.txt, pkt:3):
    /// payload "GET / HTTP/1.1\r\n" (16 bytes), DLT raw, std layout.
    /// Expected shape (from ground):
    ///   \nsnort.raw[16]:\n
    ///   <separator>\n
    ///   47 45 54 20 2F 20 48 54  54 50 2F 31 2E 31 0D 0A <pad>GET / HT TP/1.1..\n
    ///   <separator>\n
    #[test]
    fn log_net_data_matches_ground_hex_dump_shape() {
        use crate::main::snort_configp::SnortConfig;

        let payload = b"GET / HTTP/1.1\r\n";
        assert_eq!(payload.len(), 16);

        // Build a minimal Packet: DLT raw (not cooked), dsize = 16.
        let mut pkt = Packet::new(vec![], 0);
        pkt.dsize = 16;
        // packet_flags = 0 => get_pseudo_type returns "raw"

        let conf = SnortConfig::default();
        // std layout (output_wide_hex = false by default)
        // verbose_byte_dump = false by default

        let mut now = test_clock();
        let mut engine = LogEngine::default();
        let mut log = TextLog::for_test(4096);

        super::log_net_data(
            &mut log,
            payload,
            &pkt,
            &conf,
            None,    // buf_name: None => get_pseudo_type => "raw"
            "snort", // ins_name
            &mut now,
            &mut engine,
        );

        let out = log.test_bytes();
        let s = std::str::from_utf8(out).expect("utf8");

        // Header line: "\nsnort.raw[16]:\n"
        assert!(s.starts_with("\nsnort.raw[16]:\n"), "header: {:?}", &s[..20.min(s.len())]);

        // Separator line (std): "- - - - - - - - - - - -  - - - - - - - - - - - -  - - - - - - - - -\n"
        let sep = "- - - - - - - - - - - -  - - - - - - - - - - - -  - - - - - - - - -";
        assert!(s.contains(sep), "separator missing");

        // Hex frame: "47 45 54 20 2F 20 48 54  54 50 2F 31 2E 31 0D 0A "
        // (double space at the frame_break position)
        let hex_line = "47 45 54 20 2F 20 48 54  54 50 2F 31 2E 31 0D 0A ";
        assert!(s.contains(hex_line), "hex frame missing: {:?}", s);

        // ASCII part with break space at j==7: "GET / HT TP/1.1.."
        // (char 7 = 'T', then break space, then chars 8-15 = "TP/1.1" + "." + ".")
        let ascii_part = "GET / HT TP/1.1..";
        assert!(s.contains(ascii_part), "ascii part missing: {:?}", s);

        // Closing separator
        assert!(s.ends_with(&format!("{}\n", sep)), "closing separator missing");
    }

    /// ground oracle: verbose_byte_dump adds the offset column.
    #[test]
    fn log_net_data_verbose_byte_dump_offset() {
        use crate::main::snort_configp::{SnortConfig, OUTPUT_FLAG__VERBOSE_DUMP};

        let payload = b"ABC";

        let mut pkt = Packet::new(vec![], 0);
        pkt.dsize = 3;

        let mut conf = SnortConfig::default();
        conf.output_flags |= OUTPUT_FLAG__VERBOSE_DUMP;

        let mut now = test_clock();
        let mut engine = LogEngine::default();
        let mut log = TextLog::for_test(4096);

        super::log_net_data(
            &mut log,
            payload,
            &pkt,
            &conf,
            Some("test_buf"),
            "snort",
            &mut now,
            &mut engine,
        );

        let out = log.test_bytes();
        let s = std::str::from_utf8(out).expect("utf8");

        // Header with explicit buf_name
        assert!(s.contains("\nsnort.test_buf[3]:\n"), "header: {:?}", s);

        // Offset column: "%04.4X  " with offset 0 => "0000  "
        assert!(s.contains("0000  "), "offset column missing: {:?}", s);

        // Offset header: "- - -  " (std layout, verbose_byte_dump on)
        assert!(s.contains("- - -  "), "offset header missing: {:?}", s);
    }
}