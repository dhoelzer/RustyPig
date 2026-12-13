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
//! populates p->layers; this returns null until then"). So the typed-header
//! Log* functions (LogEthHeader/LogIPHeader/LogTCPHeader/LogUDPHeader/
//! LogICMPHeader/Log2ndHeader/LogIPPkt/LogPayload/LogTimeStamp/
//! LogPriorityData/LogAppID/LogXrefs/LogNetData) are BLOCKED until the
//! typed-header decode surface lands.
//!
//! What lands NOW (portable, ground-faithful, unit-tested):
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
}