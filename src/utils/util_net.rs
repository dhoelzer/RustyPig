//! Port of snort3 `src/utils/util_net.{h,cc}` (row 69).
//!
//! Ground pair (re-measured immediately before authoring, 2026-12-08):
//!   * `util_net.cc` — 65 L, md5 `e6e17ce609a23fc871e45284af975890`
//!   * `util_net.h`  — 35 L, md5 `b8f6ce87f9e996c40dbd3bf9fbfa0be3`
//!
//! The ONE function of the pair, `ObfuscateIpToText(const SfIp*, const
//! SfCidr& homenet, const SfCidr& obfunet, InetBuf&)` (h:32-:33), renders an
//! IP address into an `InetBuf` with the obfuscation net applied. It is the
//! IP-masking helper the ground loggers ride (`log/log_text.cc`,
//! `loggers/alert_syslog.cc` call sites).
//!
//! # Face mapping (the `.h`+`.cc` pair lands as ONE module)
//!
//! * `typedef char InetBuf[INET6_ADDRSTRLEN]` (h:30) — the C out-param buffer
//!   rides the landed `INET6_ADDRSTRLEN = 46` const (`sf_ip.rs:17`). The Rust
//!   face is `pub type InetBuf = [u8; INET6_ADDRSTRLEN]` (the C `char[N]`
//!   NUL-terminated buffer is modelled as a byte buffer whose slot 0 is the
//!   NUL — the `log/text_log.rs` buf posture) plus the returned `&mut InetBuf`
//!   seat. The C returns `ab` (the same buffer); the Rust face returns the
//!   buffer seat itself (the C `return ab;` at cc:63).
//! * `SnortSnprintf(ab, sizeof(ab), fmt, ...)` (cc:38/:41/:57) — the landed
//!   `cfmt::cfmt` (`utils/cfmt.rs:159`) is the SnortSnprintf mapping (the
//!   `log/messages.rs:209-:243` house precedent: `cfmt(...).chars().take(n)`
//!   carries the `sizeof(ab)` clip). The `%s` face at cc:57 renders the
//!   obfuscated `tmp.ntop(ip_str)` result.
//! * `SfCidr::is_set()` (cc:36/:45), `SfCidr::contains(ip)` returning
//!   `SFIP_CONTAINS` (cc:46 — the landed `SfIpRet::Contains`, `sf_returns.rs:16`),
//!   `SfIp::is_ip6()` (cc:37), `SfIp::obfuscate(&obfunet)` (cc:47/:52 — the
//!   landed `sf_ip.rs:724`), `SfIp::ntop(ip_str)` (cc:57 — the landed
//!   `sf_ip.rs:750`).
//! * `SfIp tmp(*ip);` (cc:44) — the C copy-construct rides the landed
//!   `SfIp` `Copy` derive (`sf_ip.rs:288`).
//!
//! # Deviations (recorded in KNOWN DEVIATIONS.md row 69)
//!
//! * `ab[0] = 0;` (cc:31) — the C NUL-initialises the buffer before the
//!   early-return; the Rust `InetBuf` seat is `[u8; 46]` and the face
//!   zero-fills slot 0 first (the same posture).
//! * `if ( !ip ) return ab;` (cc:33-:34) — the C `const SfIp*` NULL seat rides
//!   the Rust `Option<&SfIp>` face; `None` returns the zero-filled buffer.
//! * The ground `SfIpString ip_str;` out-param (cc:56) — the landed `ntop`
//!   face (`sf_ip.rs:750`) returns `Option<String>` DIRECTLY instead of
//!   filling an out-param string seat (the house ntop posture across the
//!   `sfip/` fleet); the `ip_str` local drops.
//! * `SnortSnprintf(ab, sizeof(ab), "%s", ...)` (cc:57) — the landed
//!   `cfmt::cfmt` returns the FULL converted string (no vsnprintf truncation;
//!   the `cfmt.rs:157-:159` doc) so the `sizeof(ab)` clip rides the
//!   `.chars().take(INET6_ADDRSTRLEN - 1)` face (the `messages.rs:209`
//!   house precedent), then the NUL is written at slot 0 of the byte buffer.

use crate::sfip::sf_cidr::SfCidr;
use crate::sfip::sf_ip::{SfIp, INET6_ADDRSTRLEN};
use crate::sfip::sf_returns::SfIpRet;
use crate::utils::cfmt::{cfmt, Arg};

/// `typedef char InetBuf[INET6_ADDRSTRLEN]` (h:30) — the C `char[N]`
/// NUL-terminated out-param buffer, modelled as a byte buffer (slot 0 is the
/// NUL) of the landed `INET6_ADDRSTRLEN = 46` width (`sf_ip.rs:17`).
pub type InetBuf = [u8; INET6_ADDRSTRLEN];

/// `char* ObfuscateIpToText(const SfIp* ip, const SfCidr& homenet, const
/// SfCidr& obfunet, InetBuf& ab)` (h:32-:33, cc:29-:64) — renders `ip` into
/// `ab` with the obfuscation net `obfunet` applied.
///
/// Returns the `ab` buffer seat (the C `return ab;` at cc:63 — the same
/// buffer the caller passed), so the C shared-buffer semantics are preserved.
pub fn obfuscate_ip_to_text<'a>(ip: Option<&SfIp>, homenet: &SfCidr, obfunet: &SfCidr, ab: &'a mut InetBuf) -> &'a mut InetBuf {
    // The C `return ab;` (cc:63) hands back the SAME buffer the caller passed,
    // so the return lifetime ties to `ab` ALONE (the 4 input lifetimes defeat
    // elision; only `ab` is re-returned).
    obfuscate_ip_to_text_inner(ip, homenet, obfunet, ab)
}

fn obfuscate_ip_to_text_inner<'a>(ip: Option<&SfIp>, homenet: &SfCidr, obfunet: &SfCidr, ab: &'a mut InetBuf) -> &'a mut InetBuf {
    // cc:31 `ab[0] = 0;` — NUL-initialise the buffer before the early-return.
    ab[0] = 0;

    // cc:33-:34 `if ( !ip ) return ab;` — the C `const SfIp*` NULL seat.
    let Some(ip) = ip else {
        return ab;
    };

    if !obfunet.is_set() {
        // cc:36-:42 — the un-set obfuscation net renders the masked skeleton.
        let text = if ip.is_ip6() {
            "x:x:x:x::x:x:x:x"
        } else {
            "xxx.xxx.xxx.xxx"
        };
        write_clipped(ab, text);
    } else {
        // cc:44 `SfIp tmp(*ip);` — the C copy-construct (the landed `Copy` derive).
        let mut tmp = *ip;

        if homenet.is_set() {
            // cc:46 `homenet.contains(ip) == SFIP_CONTAINS` gate.
            if homenet.contains(Some(ip)) == SfIpRet::Contains {
                tmp.obfuscate(obfunet);
            }
        } else {
            tmp.obfuscate(obfunet);
        }

        // cc:56-:57 — the landed `ntop` face returns `Option<String>`
        // DIRECTLY (the house ntop posture); the `"%s"` render rides cfmt.
        let s = tmp.ntop(false).unwrap_or_default();
        write_clipped(ab, &s);
    }

    ab
}

/// `SnortSnprintf(ab, sizeof(ab), "%s", text)` (cc:38/:41/:57) — the landed
/// `cfmt::cfmt` + the `sizeof(ab)` clip face (the `messages.rs:209` house
/// precedent: `cfmt(...).chars().take(n)`), then the NUL at slot 0.
fn write_clipped(ab: &mut InetBuf, text: &str) {
    let rendered = cfmt("%s", &[Arg::S(Some(text.into()))]);
    let bytes = rendered.as_bytes();
    let n = bytes.len().min(INET6_ADDRSTRLEN - 1);
    ab[..n].copy_from_slice(&bytes[..n]);
    ab[n] = 0;
}