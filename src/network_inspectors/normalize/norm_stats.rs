//! Row 89: `network_inspectors/normalize/norm_stats.cc` 65 L (md5
//! `c8ace675da55c58c41c60ae5935ca3f1`) + `norm_stats.h` 70 L (md5
//! `efbbd361740be387d08ce3b50bfe11fa`).
//!
//! C names VERBATIM (misc9 :461): `norm_stats`, `norm_names`, `PegCounts`,
//! `NORM_MODE_MAX`, `PC_MAX`, `TCP_PEGS_START`.
//!
//! h:28-:63 `enum PegCounts` (29 entries + PC_MAX) -> `pub enum PegCounts`.
//! h:65 `#define TCP_PEGS_START PC_TCP_TRIM_SYN` -> `pub const TCP_PEGS_START`.
//! h:67 `extern THREAD_LOCAL PegCount norm_stats[PC_MAX][NORM_MODE_MAX]`
//!      -> `thread_local! { pub static NORM_STATS: ... }`.
//! cc:27-:63 `const PegInfo norm_names[]` (29 SUM + END) -> `pub static NORM_NAMES`.
//!
//! Deviations:
//! - C `extern THREAD_LOCAL` rides `thread_local!` + `RefCell` (house law).
//! - C `NORM_MODE_MAX` (enum sentinel = 2) rides `pub const NORM_MODE_MAX: u32 = 2`.
//! - C `PC_MAX` (enum sentinel = 29) rides `pub const PC_MAX: u32 = 29`.
//! - C `TCP_PEGS_START` (== PC_TCP_TRIM_SYN ordinal 21) rides `pub const`.
//! - No dedicated ground test (zero-harness row).

use crate::framework::counts::{CountType, PegCount, PegInfo};

/// C h:65 `#define TCP_PEGS_START PC_TCP_TRIM_SYN` (ordinal 21).
pub const TCP_PEGS_START: u32 = 21;

/// C normalize.h:64 `NORM_MODE_MAX` (enum NormMode sentinel = 2).
pub const NORM_MODE_MAX: u32 = 2;

/// C h:62 `PC_MAX` (enum PegCounts sentinel = 29).
pub const PC_MAX: u32 = 29;

/// C h:28-:63 `enum PegCounts` — 29 entries + PC_MAX sentinel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum PegCounts {
    PcIp4Trim = 0,
    PcIp4Tos,
    PcIp4Df,
    PcIp4Rf,
    PcIp4Ttl,
    PcIp4Opts,
    PcIcmp4Echo,
    PcIp6Ttl,
    PcIp6Opts,
    PcIcmp6Echo,
    PcTcpSynOpt,
    PcTcpOpt,
    PcTcpPad,
    PcTcpRsv,
    PcTcpNs,
    PcTcpUrp,
    PcTcpEcnPkt,
    PcTcpTsEcr,
    PcTcpReqUrg,
    PcTcpReqPay,
    PcTcpReqUrp,
    // These peg counts are shared with stream_tcp
    PcTcpTrimSyn,
    PcTcpTrimRst,
    PcTcpTrimWin,
    PcTcpTrimMss,
    PcTcpEcnSsn,
    PcTcpTsNop,
    PcTcpIpsData,
    PcTcpBlock,
}

/// C cc:27-:63 `const PegInfo norm_names[]` — 29 SUM entries + END sentinel.
pub static NORM_NAMES: [PegInfo; 30] = [
    PegInfo { peg_type: CountType::Sum, name: "ip4_trim", help: "eth packets trimmed to datagram size" },
    PegInfo { peg_type: CountType::Sum, name: "ip4_tos", help: "type of service normalizations" },
    PegInfo { peg_type: CountType::Sum, name: "ip4_df", help: "don't frag bit normalizations" },
    PegInfo { peg_type: CountType::Sum, name: "ip4_rf", help: "reserved flag bit clears" },
    PegInfo { peg_type: CountType::Sum, name: "ip4_ttl", help: "time-to-live normalizations" },
    PegInfo { peg_type: CountType::Sum, name: "ip4_opts", help: "ip4 options cleared" },
    PegInfo { peg_type: CountType::Sum, name: "icmp4_echo", help: "icmp4 ping normalizations" },
    PegInfo { peg_type: CountType::Sum, name: "ip6_hops", help: "ip6 hop limit normalizations" },
    PegInfo { peg_type: CountType::Sum, name: "ip6_options", help: "ip6 options cleared" },
    PegInfo { peg_type: CountType::Sum, name: "icmp6_echo", help: "icmp6 echo normalizations" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_syn_options", help: "SYN only options cleared from non-SYN packets" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_options", help: "packets with options cleared" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_padding", help: "packets with padding cleared" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_reserved", help: "packets with reserved bits cleared" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_nonce", help: "packets with nonce bit cleared" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_urgent_ptr", help: "packets without data with urgent pointer cleared" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_ecn_pkt", help: "packets with ECN bits cleared" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_ts_ecr", help: "timestamp cleared on non-ACKs" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_req_urg", help: "cleared urgent pointer when urgent flag is not set" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_req_pay", help: "cleared urgent pointer and urgent flag when there is no payload" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_req_urp", help: "cleared the urgent flag if the urgent pointer is not set" },
    // These peg counts are shared with stream_tcp
    PegInfo { peg_type: CountType::Sum, name: "tcp_trim_syn", help: "tcp segments trimmed on SYN" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_trim_rst", help: "RST packets with data trimmed" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_trim_win", help: "data trimmed to window" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_trim_mss", help: "data trimmed to MSS" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_ecn_session", help: "ECN bits cleared" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_ts_nop", help: "timestamp options cleared" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_ips_data", help: "normalized segments" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_block", help: "blocked segments" },
    PegInfo { peg_type: CountType::End, name: "", help: "" },
];

thread_local! {
    /// C h:67 `extern THREAD_LOCAL PegCount norm_stats[PC_MAX][NORM_MODE_MAX]`.
    pub static NORM_STATS: std::cell::RefCell<[[PegCount; NORM_MODE_MAX as usize]; PC_MAX as usize]> =
        const { std::cell::RefCell::new([[0; NORM_MODE_MAX as usize]; PC_MAX as usize]) };
}

/// ground: `norm_stats[peg][mode]++` — the peg-count bump seat for the
/// normalizer bodies (tcp_normalizer.cc:141-162 trim_payload, :179 packet_dropper,
/// :200/:216/:231/:257 trim_*). Indexes NORM_STATS by peg ordinal and mode.
/// DEVIATION: ground indexes by the raw `PegCounts` enum value; Rust needs a
/// `repr as usize` cast (the enum is #[repr(u32)]).
pub fn bump_norm_stat(peg: PegCounts, mode: u32) {
    let peg_idx = peg as u32 as usize;
    let mode_idx = (mode % NORM_MODE_MAX) as usize;
    NORM_STATS.with(|s| {
        if peg_idx < NORM_STATS_LEN && mode_idx < NORM_MODE_LEN {
            s.borrow_mut()[peg_idx][mode_idx] += 1;
        }
    });
}

/// Number of peg rows in NORM_STATS (PC_MAX).
pub const NORM_STATS_LEN: usize = PC_MAX as usize;

/// Number of mode columns in NORM_STATS (NORM_MODE_MAX).
pub const NORM_MODE_LEN: usize = NORM_MODE_MAX as usize;
