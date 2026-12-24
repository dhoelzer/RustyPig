// flow - ported from flow/flow.h (637 L) - STUB
// Original: 637 lines, md5: 765663d466f59ac9af76344d4ba1de9b @ fe29cbe7403a
//
// Flow represents a network connection (TCP, UDP, ICMP, etc.).
// This is a STUB - the full Flow implementation is complex and not yet ported.
//
// Deviations (documented):
// - This is a minimal stub to satisfy dependencies.
// - Full Flow implementation deferred to future work.
// - session: *mut TcpSession added for Stream integration (ground: Session* session, flow.h:510).
// - pkt_type: u8 added for Stream integration (ground: PktType pkt_type, flow.h:593).

use crate::stream::tcp::tcp_session::TcpSession;

/// PktType - ground: framework/decode_data.h:45-48 (enum class PktType)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PktType {
    None = 0,
    Ip = 1,
    Tcp = 2,
    Udp = 3,
    Icmp = 4,
    User = 5,
    File = 6,
    Pdu = 7,
    /// ground: `PktType::MAX` (decode_data.h:48) — sentinel == 8, used as the
    /// protocol-array bound (flow_cache.rs:39 `max_protocols`).
    Max = 8,
}

/// LwState - ground: flow/flow.h:156-165 (struct LwState)
/// Rust: minimal struct for Stream integration (ipprotocol field)
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct LwState {
    /// ground: uint32_t session_flags
    pub session_flags: u32,

    /// ground: int16_t ipprotocol
    pub ipprotocol: i16,

    /// ground: SnortProtocolId snort_protocol_id
    pub snort_protocol_id: u16,

    /// ground: char direction
    pub direction: i8,

    /// ground: char ignore_direction
    pub ignore_direction: i8,
}

impl Default for LwState {
    fn default() -> Self {
        Self {
            session_flags: 0,
            ipprotocol: 0,
            snort_protocol_id: 0,
            direction: 0,
            ignore_direction: 0,
        }
    }
}

/// SnortProtocolId constants - ground: target_based/snort_protocols.h:38-44
pub const SNORT_PROTO_IP: i16 = 1;
pub const SNORT_PROTO_ICMP: i16 = 2;
pub const SNORT_PROTO_TCP: i16 = 3;
pub const SNORT_PROTO_UDP: i16 = 4;
pub const SNORT_PROTO_FILE: i16 = 5;

/// SSNFLAG_DROP_CLIENT - ground: flow/flow.h:77
pub const SSNFLAG_DROP_CLIENT: u32 = 0x00010000;

/// SSNFLAG_DROP_SERVER - ground: flow/flow.h:78
pub const SSNFLAG_DROP_SERVER: u32 = 0x00020000;

/// SSNFLAG_BLOCK - ground: flow/flow.h:97
pub const SSNFLAG_BLOCK: u32 = SSNFLAG_DROP_CLIENT | SSNFLAG_DROP_SERVER;

/// STREAM_STATE_BLOCK_PENDING - ground: flow/flow.h:107
pub const STREAM_STATE_BLOCK_PENDING: u16 = 0x0080;

/// ground: #define SSNFLAG_TIMEDOUT 0x00001000 (flow.h:71)
pub const SSNFLAG_TIMEDOUT: u32 = 0x00001000;

/// ground: `#define SSNFLAG_HARD_EXPIRATION 0x40000000` (flow.h:86)
pub const SSNFLAG_HARD_EXPIRATION: u32 = 0x40000000;

/// ground: `#define SSNFLAG_MIDSTREAM 0x00000008` (flow.h:59)
pub const SSNFLAG_MIDSTREAM: u32 = 0x00000008;

/// ground: `#define SSNFLAG_NO_DETECT_TO_CLIENT 0x02000000` (flow.h:85)
pub const SSNFLAG_NO_DETECT_TO_CLIENT: u32 = 0x02000000;

/// ground: `#define SSNFLAG_NO_DETECT_TO_SERVER 0x04000000` (flow.h:86)
pub const SSNFLAG_NO_DETECT_TO_SERVER: u32 = 0x04000000;

/// ground: `#define SSNFLAG_PRUNED 0x00002000` (flow.h:71)
pub const SSNFLAG_PRUNED: u32 = 0x00002000;

/// ground: `#define SSNFLAG_SEEN_CLIENT 0x00000001` (flow.h:53)
pub const SSNFLAG_SEEN_CLIENT: u32 = 0x00000001;

/// ground: `#define SSNFLAG_SEEN_SERVER 0x00000002` (flow.h:55)
pub const SSNFLAG_SEEN_SERVER: u32 = 0x00000002;

/// ground: `#define SSNFLAG_ESTABLISHED 0x00000004` (flow.h:58)
pub const SSNFLAG_ESTABLISHED: u32 = 0x00000004;

/// ground: `#define SSNFLAG_TCP_PSEUDO_EST 0x00008000` (flow.h:75)
pub const SSNFLAG_TCP_PSEUDO_EST: u32 = 0x00008000;

/// ground: `#define SSNFLAG_ABORT_CLIENT 0x10000000` (flow.h:88)
pub const SSNFLAG_ABORT_CLIENT: u32 = 0x10000000;

/// ground: `#define SSNFLAG_ABORT_SERVER 0x20000000` (flow.h:89)
pub const SSNFLAG_ABORT_SERVER: u32 = 0x20000000;

/// ground: `#define SSNFLAG_PROXIED 0x01000000` (flow.h:84)
pub const SSNFLAG_PROXIED: u32 = 0x01000000;

/// ground: `#define SSNFLAG_SEEN_BOTH (SSNFLAG_SEEN_SERVER | SSNFLAG_SEEN_CLIENT)` (flow.h:96)
pub const SSNFLAG_SEEN_BOTH: u32 = SSNFLAG_SEEN_SERVER | SSNFLAG_SEEN_CLIENT;

/// ground: `#define SSNFLAG_KEEP_FLOW 0x80000000` (flow.h:87)
pub const SSNFLAG_KEEP_FLOW: u32 = 0x80000000;

/// ground: `#define SSNFLAG_ECN_CLIENT_QUERY 0x00000010` (flow.h:61)
pub const SSNFLAG_ECN_CLIENT_QUERY: u32 = 0x00000010;

/// ground: `#define SSNFLAG_ECN_SERVER_REPLY 0x00000020` (flow.h:62)
pub const SSNFLAG_ECN_SERVER_REPLY: u32 = 0x00000020;

/// ground: `#define SSNFLAG_CLIENT_FIN 0x00000040` (flow.h:63) — server sent fin
pub const SSNFLAG_CLIENT_FIN: u32 = 0x00000040;

/// ground: `#define SSNFLAG_SERVER_FIN 0x00000080` (flow.h:64) — client sent fin
pub const SSNFLAG_SERVER_FIN: u32 = 0x00000080;

/// ground: `#define SSNFLAG_COUNTED_INITIALIZE 0x00000100` (flow.h:66)
pub const SSNFLAG_COUNTED_INITIALIZE: u32 = 0x00000100;

/// ground: `#define SSNFLAG_COUNTED_ESTABLISH 0x00000200` (flow.h:67)
pub const SSNFLAG_COUNTED_ESTABLISH: u32 = 0x00000200;

/// ground: `#define SSNFLAG_COUNTED_CLOSING 0x00000400` (flow.h:68)
pub const SSNFLAG_COUNTED_CLOSING: u32 = 0x00000400;

/// ground: `#define SSNFLAG_COUNTED_CLOSED 0x00000800` (flow.h:69)
pub const SSNFLAG_COUNTED_CLOSED: u32 = 0x00000800;

/// ground: `#define SSNFLAG_RESET 0x00004000` (flow.h:73)
pub const SSNFLAG_RESET: u32 = 0x00004000;

/// ground: `#define SSNFLAG_STREAM_ORDER_BAD 0x00100000` (flow.h:80)
pub const SSNFLAG_STREAM_ORDER_BAD: u32 = 0x00100000;

/// ground: `#define SSNFLAG_CLIENT_SWAP 0x00200000` (flow.h:81)
pub const SSNFLAG_CLIENT_SWAP: u32 = 0x00200000;

/// ground: `#define SSNFLAG_CLIENT_SWAPPED 0x00400000` (flow.h:82)
pub const SSNFLAG_CLIENT_SWAPPED: u32 = 0x00400000;

/// ground: `#define SSNFLAG_NONE 0x00000000` (flow.h:94)
pub const SSNFLAG_NONE: u32 = 0x00000000;

/// ground: `#define SSNFLAG_SEEN_SENDER SSNFLAG_SEEN_CLIENT` (flow.h:54)
pub const SSNFLAG_SEEN_SENDER: u32 = SSNFLAG_SEEN_CLIENT;

/// ground: `#define SSNFLAG_SEEN_RESPONDER SSNFLAG_SEEN_SERVER` (flow.h:56)
pub const SSNFLAG_SEEN_RESPONDER: u32 = SSNFLAG_SEEN_SERVER;

/// ground: #define STREAM_STATE_TIMEDOUT 0x0010 (flow.h:104)
pub const STREAM_STATE_TIMEDOUT: u16 = 0x0010;

/// ground: #define STREAM_STATE_DROP_CLIENT 0x0002 (flow.h:101)
pub const STREAM_STATE_DROP_CLIENT: u16 = 0x0002;

/// ground: #define STREAM_STATE_DROP_SERVER 0x0004 (flow.h:102)
pub const STREAM_STATE_DROP_SERVER: u16 = 0x0004;

/// ground: #define STREAM_STATE_NONE 0x0000 (flow.h:99)
pub const STREAM_STATE_NONE: u16 = 0x0000;

/// ground: #define STREAM_STATE_ESTABLISHED 0x0001 (flow.h:100)
pub const STREAM_STATE_ESTABLISHED: u16 = 0x0001;

/// ground: #define STREAM_STATE_MIDSTREAM 0x0008 (flow.h:103)
pub const STREAM_STATE_MIDSTREAM: u16 = 0x0008;

/// ground: #define STREAM_STATE_UNREACH 0x0020 (flow.h:105)
pub const STREAM_STATE_UNREACH: u16 = 0x0020;

/// ground: #define STREAM_STATE_CLOSED 0x0040 (flow.h:106)
pub const STREAM_STATE_CLOSED: u16 = 0x0040;

/// ground: #define STREAM_STATE_RELEASING 0x0100 (flow.h:108)
pub const STREAM_STATE_RELEASING: u16 = 0x0100;

/// ground: #define FROM_SERVER 0 (stream.h:48)
pub const FROM_SERVER: u8 = 0;
/// ground: #define FROM_CLIENT 1 (stream.h:49)
pub const FROM_CLIENT: u8 = 1;




/// Flow - ground: flow/flow.h (class Flow)
/// Rust: STUB - minimal struct to satisfy dependencies.
/// ground: enum class FlowState : uint8_t (flow.h:173-179)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FlowState {
    Setup = 0,
    Inspect = 1,
    Block = 2,
    Reset = 3,
    Allow = 4,
}

pub struct Flow {
    // Stub fields - full implementation deferred
    _placeholder: u32,

    /// ground: FlowState flow_state (flow.h - set_state, flow.h:314)
    pub flow_state: FlowState,

    /// ground: Flow* prev = nullptr (flow.h:508)
    /// Rust: raw pointer for FlowUniList integration
    pub prev: *mut Flow,

    /// ground: Flow* next = nullptr (flow.h:509)
    /// Rust: raw pointer for FlowUniList integration
    pub next: *mut Flow,

    /// ground: Session* session = nullptr (flow.h:510)
    /// Rust: raw pointer for Stream integration (cast to TcpSession in stream_impl)
    pub session: *mut TcpSession,

    /// ground: PktType pkt_type = PktType::NONE (flow.h:593)
    pub pkt_type: u8,

    /// ground: LwState ssn_state (flow.h:562)
    pub ssn_state: LwState,

    /// ground: uint16_t session_state = 0 (flow.h:590)
    pub session_state: u16,

    /// ground: uint8_t response_count = 0 (flow.h:600)
    pub response_count: u8,

    /// ground: uint8_t dump_code = 0 (flow.h:601) — flow dump/debug code.
    pub dump_code: u8,

    /// ground: uint16_t ssn_policy = 0 (flow.h:589) — session policy id.
    pub ssn_policy: u16,

    /// ground: uint8_t ip_proto = 0 (flow.h:592) — the flow's IP protocol number.
    pub ip_proto: u8,

    /// ground: uint8_t inner_client_ttl = 0 (flow.h:595)
    pub inner_client_ttl: u8,
    /// ground: uint8_t inner_server_ttl = 0 (flow.h:596)
    pub inner_server_ttl: u8,
    /// ground: uint8_t outer_client_ttl = 0 (flow.h:597)
    pub outer_client_ttl: u8,
    /// ground: uint8_t outer_server_ttl = 0 (flow.h:598)
    pub outer_server_ttl: u8,

    // ---- FlowCache-required fields (ground flow.h:500-614) ----

    /// ground: `const FlowKey* key = nullptr` (flow.h:503).
    /// DEVIATION: ground stores a pointer into the hash node's inline key
    /// storage. Rust owns the key by value instead — a raw pointer into a
    /// `Vec<XHashNode>` would be invalidated by reallocation, and FlowCache
    /// needs the key for release/remove lookups. Functionally equivalent.
    pub key: crate::flow::flow_key::FlowKey,

    /// ground: `long last_data_seen = 0` (flow.h:515)
    pub last_data_seen: i64,

    /// ground: `uint64_t expire_time = 0` (flow.h:535)
    pub expire_time: u64,

    /// ground: `std::atomic_ullong inspection_duration{0}` (flow.h:609) —
    /// accumulated inspection time, used by fetch_add_inspection_duration.
    pub inspection_duration: std::sync::atomic::AtomicU64,

    /// ground: `uint16_t inspected_packet_count{0}` (flow.h:610) — set when the
    /// flow transitions past FlowState::INSPECT.
    pub inspected_packet_count: u16,

    /// ground: `uint32_t idle_timeout = 0` (flow.h:550)
    pub idle_timeout: u32,

    /// ground: `uint32_t default_session_timeout = 0` (flow.h:549)
    pub default_session_timeout: u32,

    /// ground: `unsigned reload_id = 0` (flow.h:548)
    pub reload_id: u32,

    /// ground: `unsigned network_policy_id = 0` (flow.h:543)
    pub network_policy_id: u32,
    /// ground: `unsigned inspection_policy_id = 0` (flow.h:546)
    pub inspection_policy_id: u32,
    /// ground: `unsigned ips_policy_id = 0` (flow.h:547)
    pub ips_policy_id: u32,

    /// ground: `uint32_t flow_id = 0` (flow.h:551)
    pub flow_id: u32,

    /// ground: `size_t mem_bytes = sizeof(Flow)` (flow.h:613)
    pub mem_bytes: usize,
    /// ground: `size_t peak_mem_bytes = sizeof(Flow)` (flow.h:614)
    pub peak_mem_bytes: usize,

    /// ground: the 22-bit `flags` bitfield struct (flow.h:553-580). Only the
    /// bits FlowCache reads/writes are landed; the rest are documented as
    /// omitted. `in_allowlist` is the one FlowCache actually toggles.
    pub flags: FlowFlags,

    /// ground: `FilteringState filtering_state` (flow.h:539) — per-flow
    /// filtering generation bookkeeping.
    pub filtering_state: FilteringState,

    /// ground: `SfIp client_ip = {};` (flow.h:523)
    /// The client-side IP of the flow. Used by the meta-ack pseudo-packet ctor.
    pub client_ip: crate::sfip::sf_ip::SfIp,

    /// ground: `SfIp server_ip = {};` (flow.h:524)
    /// The server-side IP of the flow. Used by the meta-ack pseudo-packet ctor.
    pub server_ip: crate::sfip::sf_ip::SfIp,

    /// ground: `uint16_t client_port = 0;` (flow.h:586)
    /// The client-side port of the flow. Used by Flow::set_direction().
    pub client_port: u16,

    /// ground: `uint16_t server_port = 0;` (flow.h:587)
    /// The server-side port of the flow. Used by Flow::set_direction().
    pub server_port: u16,

    /// Stand-in for ground `IpsContextChain context_chain` (flow.h:519) —
    /// only the `.front()` suspension bit that `is_suspended()` reads is
    /// needed by FlowCache::timeout. IpsContextChain itself is un-landed.
    pub suspended: bool,

    /// ground: `uint64_t connection_id = 0` (flow.h:617) — Connection ID value
    /// provided from a plugin.
    pub connection_id: u64,

    /// ground: `int32_t client_intf = 0` (flow.h:582)
    pub client_intf: i32,
    /// ground: `int32_t server_intf = 0` (flow.h:583)
    pub server_intf: i32,

    /// ground: `int16_t client_group = 0` (flow.h:585)
    pub client_group: i16,
    /// ground: `int16_t server_group = 0` (flow.h:586)
    pub server_group: i16,

    /// ground: `struct timeval prev_packet_time = {0, 0}` (flow.h:545)
    pub prev_packet_time: crate::file_api::file_lib::TimeVal,

    /// ground: `BitOp* bitop = nullptr` (flow.h:504) — IPS flow-bit set for this
    /// flow. Null-pointer stand-in: BitOp is landed at helpers/bitop.rs but the
    /// Flow face only needs the seat.
    pub bitop: *mut crate::helpers::bitop::BitOp,

    /// ground: `FlowHAState* ha_state = nullptr` (flow.h:505) — HA state for this
    /// flow. FlowHAState is landed at flow/ha.rs (unit-struct placeholder face).
    pub ha_state: *mut crate::flow::ha::FlowHAState,

    /// ground: `LwState previous_ssn_state = {}` (flow.h:527) — the flow's
    /// session state before the last direction swap.
    pub previous_ssn_state: LwState,

    /// ground: `DAQ_Verdict last_verdict = MAX_DAQ_VERDICT` (flow.h:540) — verdict
    /// of the last action taken on the flow.
    pub last_verdict: u32,

    /// ground: `std::bitset<64> data_log_filtering_state` (flow.h:538) — per-bit
    /// filtering state for data logging.
    pub data_log_filtering_state: u64,

    /// ground: `Layer* mpls_client = nullptr` (flow.h:516) — per-direction MPLS
    /// layer. Null seat; the Layer face is not yet wired into Flow.
    pub mpls_client: *mut crate::protocols::layer::Layer,

    /// ground: `Layer* mpls_server = nullptr` (flow.h:517)
    pub mpls_server: *mut crate::protocols::layer::Layer,

    /// ground: `FlowStats flowstats = {}` (flow.h:520)
    pub flowstats: FlowStats,

    /// ground: `FlowStash stash{this};` (flow.h:496) — per-flow stash keyed by
    /// string. DEVIATION: ground inits in-class with `this`; Rust cannot form a
    /// self-pointer inside a literal, so Flow::new() post-inits it via
    /// stash.set_owner(). The owner seat is a raw *mut Flow (self-referential,
    /// exactly like ground's `Flow* const owner_flow`); it is only ever
    /// dereferenced for sub_mem, which is deferred in both containers.
    pub stash: crate::flow::flow_stash::FlowStash,

    /// ground: `FlowDataStore flow_data{this};` (flow.h:497) — per-flow
    /// FlowData store. Same DEVIATION/owner-seat note as `stash` above.
    pub flow_data: crate::flow::flow_data::FlowDataStore,

    /// ground: `Inspector* ssn_client = nullptr;` (flow.h:511) — the session
    /// inspector for the client direction. DEVIATION: ground calls add_ref/rem_ref
    /// on the Inspector; Rust's Inspector is an empty placeholder with no refcount,
    /// so the set/clear methods are no-ops.
    pub ssn_client: *mut crate::framework::inspector::Inspector,

    /// ground: `Inspector* ssn_server = nullptr;` (flow.h:512) — the session
    /// inspector for the server direction. Same DEVIATION as `ssn_client`.
    pub ssn_server: *mut crate::framework::inspector::Inspector,

    /// ground: `Inspector* clouseau = nullptr;` (flow.h:529) — service identifier
    /// inspector. Same DEVIATION as `ssn_client`.
    pub clouseau: *mut crate::framework::inspector::Inspector,

    /// ground: `Inspector* gadget = nullptr;` (flow.h:530) — service handler
    /// inspector. Same DEVIATION as `ssn_client`.
    pub gadget: *mut crate::framework::inspector::Inspector,

    /// ground: `Inspector* assistant_gadget = nullptr;` (flow.h:531) — assistant
    /// service handler inspector. Same DEVIATION as `ssn_client`.
    pub assistant_gadget: *mut crate::framework::inspector::Inspector,

    /// ground: `Inspector* data = nullptr;` (flow.h:532) — protocol decoder
    /// inspector. DEVIATION: ground calls add_ref/rem_ref; Rust Inspector has
    /// no refcount, so the set/clear methods are no-ops.
    pub data: *mut crate::framework::inspector::Inspector,

    /// ground: `const char* service = nullptr;` (flow.h:533) — service name
    /// string. DEVIATION: Rust stores a static &str or null; ground stores a
    /// raw C string pointer.
    pub service: *const std::os::raw::c_char,

    /// ground: `DeferredTrust deferred_trust;` (flow.h:493) — deferred trust
    /// state for session trust management.
    pub deferred_trust: crate::flow::deferred_trust::DeferredTrust,
}

/// ground: `struct FlowStats` (flow.h:145-155) — per-flow packet/byte counters
/// and latency accumulators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowStats {
    /// ground: `uint64_t client_pkts` (flow.h:147)
    pub client_pkts: u64,
    /// ground: `uint64_t server_pkts` (flow.h:148)
    pub server_pkts: u64,
    /// ground: `uint64_t client_bytes` (flow.h:149)
    pub client_bytes: u64,
    /// ground: `uint64_t server_bytes` (flow.h:150)
    pub server_bytes: u64,
    /// ground: `struct timeval start_time` (flow.h:151)
    pub start_time: crate::file_api::file_lib::TimeVal,
    /// ground: `uint64_t total_flow_latency` (flow.h:152)
    pub total_flow_latency: u64,
    /// ground: `uint64_t total_rule_latency` (flow.h:153)
    pub total_rule_latency: u64,
}

impl Default for FlowStats {
    fn default() -> Self {
        Self {
            client_pkts: 0,
            server_pkts: 0,
            client_bytes: 0,
            server_bytes: 0,
            start_time: crate::file_api::file_lib::TimeVal::default(),
            total_flow_latency: 0,
            total_rule_latency: 0,
        }
    }
}

/// ground: the anonymous `flags` bitfield struct (flow.h:553-580). All
/// self-contained bool bits are landed here (ground defaults them to false
/// via `flags = {}`, matching Rust's Default derive).
#[derive(Debug, Clone, Copy, Default)]
pub struct FlowFlags {
    /// ground: `bool in_allowlist : 1` (flow.h:577)
    pub in_allowlist: bool,
    /// ground: `bool allowed_on_excess : 1` (flow.h:578)
    pub allowed_on_excess: bool,
    /// ground: `bool disable_inspect : 1` (flow.h:558)
    pub disable_inspect: bool,
    /// ground: `bool client_initiated : 1` (flow.h:555) — set if the first packet on
    /// the flow was from the side that is considered the client.
    pub client_initiated: bool,
    /// ground: `bool key_is_reversed : 1` (flow.h:557) — the _l members are the destinations.
    pub key_is_reversed: bool,
    /// ground: `bool app_direction_swapped : 1` (flow.h:558) — packet direction swapped
    /// from application perspective.
    pub app_direction_swapped: bool,
    /// ground: `bool trigger_detained_packet_event : 1` (flow.h:560)
    pub trigger_detained_packet_event: bool,
    /// ground: `bool trigger_finalize_event : 1` (flow.h:561)
    pub trigger_finalize_event: bool,
    /// ground: `bool use_direct_inject : 1` (flow.h:562)
    pub use_direct_inject: bool,
    /// ground: `bool data_decrypted : 1` (flow.h:563) — current flow data is decrypted
    /// TLS application data.
    pub data_decrypted: bool,
    /// ground: `bool snort_proto_id_set_by_ha : 1` (flow.h:564)
    pub snort_proto_id_set_by_ha: bool,
    /// ground: `bool efd_flow : 1` (flow.h:565) — current flow is an elephant flow.
    pub efd_flow: bool,
    /// ground: `bool svc_event_generated : 1` (flow.h:566) — FLOW_NO_SERVICE_EVENT
    /// was generated for this flow.
    pub svc_event_generated: bool,
    /// ground: `bool retry_queued : 1` (flow.h:567) — a packet was queued for retry.
    pub retry_queued: bool,
    /// ground: `bool ha_flow : 1` (flow.h:568) — created by an HA message.
    pub ha_flow: bool,
    /// ground: `bool disable_reassembly_by_ips : 1` (flow.h:569) — IPS disabled
    /// reassembly for this flow.
    pub disable_reassembly_by_ips: bool,
    /// ground: `bool ips_block_event_suppressed : 1` (flow.h:570)
    pub ips_block_event_suppressed: bool,
    /// ground: `bool ips_wblock_event_suppressed : 1` (flow.h:571)
    pub ips_wblock_event_suppressed: bool,
    /// ground: `bool ips_pblock_event_suppressed : 1` (flow.h:572)
    pub ips_pblock_event_suppressed: bool,
    /// ground: `bool binder_action_allow : 1` (flow.h:573)
    pub binder_action_allow: bool,
    /// ground: `bool binder_action_block : 1` (flow.h:574)
    pub binder_action_block: bool,
    /// ground: `bool do_not_decrypt : 1` (flow.h:578)
    pub do_not_decrypt: bool,
}

/// ground: `struct FilteringState` (flow.h:122-142) — per-flow filtering
/// generation bookkeeping (used by the allowlist/excess filtering path).
#[derive(Debug, Clone, Copy, Default)]
pub struct FilteringState {
    /// ground: `uint8_t generation_id = 0` (flow.h:124)
    pub generation_id: u8,
    /// ground: `bool matched = false` (flow.h:125)
    pub matched: bool,
}

impl FilteringState {
    /// ground: `void clear()` (flow.h:127-130)
    pub fn clear(&mut self) {
        self.generation_id = 0;
        self.matched = false;
    }

    /// ground: `bool was_checked(uint8_t id) const` (flow.h:132-135)
    /// Body: `return generation_id and (generation_id == id);`
    pub fn was_checked(&self, id: u8) -> bool {
        self.generation_id != 0 && (self.generation_id == id)
    }

    /// ground: `void set_matched(uint8_t id, bool match)` (flow.h:137-140)
    pub fn set_matched(&mut self, id: u8, match_: bool) {
        self.generation_id = id;
        self.matched = match_;
    }
}

impl Flow {
    /// Create a new Flow (stub)
    pub fn new() -> Self {
        let mut flow = Self {
            _placeholder: 0,
            prev: std::ptr::null_mut(),
            next: std::ptr::null_mut(),
            session: std::ptr::null_mut(),
            pkt_type: PktType::None as u8,
            ssn_state: LwState::default(),
            session_state: 0,
            response_count: 0,
            dump_code: 0,
            ssn_policy: 0,
            ip_proto: 0,
            flow_state: FlowState::Setup,
            inner_client_ttl: 0,
            inner_server_ttl: 0,
            outer_client_ttl: 0,
            outer_server_ttl: 0,
            // FlowCache-required fields (ground flow.h:500-614).
            key: crate::flow::flow_key::FlowKey::default(),
            last_data_seen: 0,
            expire_time: 0,
            inspection_duration: std::sync::atomic::AtomicU64::new(0),
            inspected_packet_count: 0,
            idle_timeout: 0,
            default_session_timeout: 0,
            reload_id: 0,
            network_policy_id: 0,
            inspection_policy_id: 0,
            ips_policy_id: 0,
            flow_id: 0,
            mem_bytes: std::mem::size_of::<Flow>(),
            peak_mem_bytes: std::mem::size_of::<Flow>(),
            flags: FlowFlags::default(),
            filtering_state: FilteringState::default(),
            client_ip: crate::sfip::sf_ip::SfIp::new(),
            server_ip: crate::sfip::sf_ip::SfIp::new(),
            client_port: 0,
            server_port: 0,
            suspended: false,
            connection_id: 0,
            client_intf: 0,
            server_intf: 0,
            client_group: 0,
            server_group: 0,
            prev_packet_time: crate::file_api::file_lib::TimeVal::default(),
            bitop: std::ptr::null_mut(),
            ha_state: std::ptr::null_mut(),
            previous_ssn_state: LwState::default(),
            last_verdict: crate::packet_io::sfdaq::MAX_DAQ_VERDICT,
            data_log_filtering_state: 0,
            // ground: Layer* mpls_client = nullptr (flow.h:516)
            mpls_client: std::ptr::null_mut(),
            // ground: Layer* mpls_server = nullptr (flow.h:517)
            mpls_server: std::ptr::null_mut(),
            // ground: FlowStats flowstats = {} (flow.h:520)
            flowstats: FlowStats::default(),
            // ground: FlowStash stash{this}; (flow.h:496) — owner attached
            // below via set_owner (Rust cannot form a self-pointer in a literal).
            stash: crate::flow::flow_stash::FlowStash::new(std::ptr::null_mut()),
            // ground: FlowDataStore flow_data{this}; (flow.h:497)
            flow_data: crate::flow::flow_data::FlowDataStore::new(std::ptr::null_mut()),
            // ground: Inspector* ssn_client = nullptr (flow.h:511)
            ssn_client: std::ptr::null_mut(),
            // ground: Inspector* ssn_server = nullptr (flow.h:512)
            ssn_server: std::ptr::null_mut(),
            // ground: Inspector* clouseau = nullptr (flow.h:529)
            clouseau: std::ptr::null_mut(),
            // ground: Inspector* gadget = nullptr (flow.h:530)
            gadget: std::ptr::null_mut(),
            // ground: Inspector* assistant_gadget = nullptr (flow.h:531)
            assistant_gadget: std::ptr::null_mut(),
            // ground: Inspector* data = nullptr (flow.h:532)
            data: std::ptr::null_mut(),
            // ground: const char* service = nullptr (flow.h:533)
            service: std::ptr::null(),
            // ground: DeferredTrust deferred_trust; (flow.h:493)
            deferred_trust: crate::flow::deferred_trust::DeferredTrust::default(),
        };
        // ground: stash{this} / flow_data{this} (flow.h:496-497) — the owner
        // seat is the Flow itself. Raw self-pointer: dereferenced for
        // sub_mem/add_mem accounting legs (null-guarded inside the stores).
        // CAVEAT: this captures the pointer on the LOCAL `flow`; the return
        // below MOVES the Flow, so the seat dangles and the accounting legs
        // miss the live Flow. Callers that settle the Flow at a known address
        // (FlowCache::allocate after Box::into_raw) MUST call attach_owner()
        // to re-attach at the final address. See attach_owner below.
        let me = &mut flow as *mut Flow;
        flow.stash.set_owner(me);
        flow.flow_data.set_owner(me);
        flow
    }

    /// Re-attach the owner self-pointer AFTER the Flow has been moved to its
    /// final address. ground: FlowStash stash{this} / FlowDataStore
    /// flow_data{this} (flow.h:496-497) — in C++ the member address IS the
    /// Flow address, so the owner is always correct. Rust cannot form a
    /// self-pointer in a literal AND Flow::new() returns by value, so the
    /// owner captured on the local in new() dangles after the move. Callers
    /// that settle a Flow at a known address (e.g. FlowCache::allocate after
    /// Box::into_raw) MUST call this so the add_mem/sub_mem accounting legs
    /// reach the live Flow. DEVIATION from the ground ctor init, forced by
    /// Rust's by-value return.
    pub fn attach_owner(&mut self) {
        let me: *mut Flow = self;
        self.stash.set_owner(me);
        self.flow_data.set_owner(me);
    }
}

impl Default for Flow {
    fn default() -> Self {
        Self::new()
    }
}

impl Flow {
    /// ground: `static void Flow::delete_mpls_layer(Layer* mpls_layer)`
    /// (flow.h:484-492) — frees the MPLS layer's start buffer (when non-null)
    /// and the layer itself.
    /// DEVIATION: Rust uses raw-pointer null-guard + manual free; ground uses
    /// delete[]/delete. The Layer face is a null seat here, so this is a no-op
    /// in practice.
    fn delete_mpls_layer(mpls_layer: *mut crate::protocols::layer::Layer) {
        // ground flow.h:486: if (mpls_layer)
        if !mpls_layer.is_null() {
            // ground flow.h:488: if (mpls_layer->length) delete[] mpls_layer->start;
            // DEVIATION: Rust does not free the start buffer (Layer is a null
            // seat; the allocation face is not wired).
            // ground flow.h:490: delete mpls_layer;
            // DEVIATION: Rust does not free the layer (null seat).
        }
    }

    /// ground: `void Flow::clean()` (flow.cc:120-132) — frees the MPLS layers
    /// and bitop, clears filtering_state, and zeroes the inspection counters.
    pub fn clean(&mut self) {
        // ground flow.cc:122-125: delete_mpls_layer(mpls_client); mpls_client =
        // nullptr; delete_mpls_layer(mpls_server); mpls_server = nullptr;
        Self::delete_mpls_layer(self.mpls_client);
        self.mpls_client = std::ptr::null_mut();
        Self::delete_mpls_layer(self.mpls_server);
        self.mpls_server = std::ptr::null_mut();
        // ground flow.cc:126-127: delete bitop; bitop = nullptr;
        // DEVIATION: Rust does not free bitop (BitOp is a placeholder struct).
        self.bitop = std::ptr::null_mut();
        // ground flow.cc:90 (Flow::~Flow): delete ha_state; ha_state = nullptr;
        // DEVIATION: Rust does not free ha_state here. When HA is active,
        // Flow::init allocates it (Box::into_raw, flow.rs:1116); the box is
        // leaked per the house leak convention (Flow itself is never freed
        // either — flow_cache.rs remove() DEVIATION). Nothing frees ha_state,
        // so no double-free is possible. Nulling here would orphan the pointer
        // without freeing, so it is left as-is (ground nulls it only inside the
        // destructor, which Rust never runs).
        // ground flow.cc:128: filtering_state.clear();
        self.filtering_state.clear();
        // ground flow.cc:130-131: inspected_packet_count = 0; inspection_duration = 0;
        self.inspected_packet_count = 0;
        self.inspection_duration.store(0, std::sync::atomic::Ordering::Relaxed);
    }

    /// ground: `void Flow::free_flow_data()` (flow.cc:276-281) — drops all
    /// FlowData entries and resets the stash.
    pub fn free_flow_data(&mut self) {
        // ground flow.cc:278: flow_data.clear();
        self.flow_data.clear();
        // ground flow.cc:279: stash.reset();
        self.stash.reset();
    }

    /// ground: `void Flow::free_flow_data(unsigned id)` (flow.h:202-203) —
    /// erases the FlowData entry with the given id.
    pub fn free_flow_data_by_id(&mut self, id: u32) {
        // ground flow.h:203: flow_data.erase(id);
        self.flow_data.erase(id);
    }

    /// ground: `void Flow::free_flow_data(const FlowData* fd)` (flow.h:204-208) —
    /// erases the FlowData entry pointed to by fd (if non-null).
    pub fn free_flow_data_by_ptr(&mut self, fd: *const crate::flow::flow_data::FlowData) {
        // ground flow.h:206-207: if (fd) flow_data.erase(fd->get_id());
        if !fd.is_null() {
            let id = unsafe { (*fd).get_id() };
            self.flow_data.erase(id);
        }
    }

    /// ground: `FlowData* Flow::get_flow_data(unsigned id) const` (flow.h:200-201) —
    /// retrieves the FlowData entry with the given id (or null if not found).
    pub fn get_flow_data(&self, id: u32) -> *mut crate::flow::flow_data::FlowData {
        // ground flow.h:201: return flow_data.get(id);
        self.flow_data.get(id)
    }

    /// ground: `void Flow::set_flow_data(FlowData* fd)` (flow.h:195-199) —
    /// attaches a FlowData entry to this flow.
    pub fn set_flow_data(&mut self, fd: *mut crate::flow::flow_data::FlowData) {
        // ground flow.h:197: assert(fd);
        debug_assert!(!fd.is_null());
        // ground flow.h:198: flow_data.set(fd);
        self.flow_data.set(fd);
    }

    /// ground: `void Flow::call_handlers(Packet* p, FlowDataHandlerType handler_type = HANDLER_RETRANSMIT) const`
    /// (flow.h:210-214) — dispatches handle_retransmit/handle_eof to all FlowData entries.
    pub fn call_handlers(
        &self,
        p: *mut crate::protocols::packet::Packet,
        handler_type: crate::flow::flow_data::FlowDataHandlerType,
    ) {
        // ground flow.h:213: flow_data.call_handlers(p, handler_type);
        self.flow_data.call_handlers(p as *mut std::os::raw::c_void, handler_type);
    }

    /// ground: `void Flow::restart(bool dump_flow_data)` (flow.cc:179-206) —
    /// resets the flow for reuse as a new logical session.
    pub fn restart(&mut self, dump_flow_data: bool) {
        // ground flow.cc:181: DetectionEngine::onload(this);
        // DEVIATION: onload requires a DetectionEngineRuntime seam which Flow
        // cannot reach; the leg is omitted (the offloader/offload path is
        // never wired in this port).
        // ground flow.cc:183-184: if (dump_flow_data) free_flow_data();
        if dump_flow_data {
            self.free_flow_data();
        }
        // ground flow.cc:186: clean();
        self.clean();
        // ground flow.cc:188: flags.svc_event_generated = false;
        self.flags.svc_event_generated = false;
        // ground flow.cc:190: const uint32_t prev_session_flags = ssn_state.session_flags;
        let prev_session_flags = self.ssn_state.session_flags;
        // ground flow.cc:192: ssn_state.ignore_direction = 0;
        self.ssn_state.ignore_direction = 0;
        // ground flow.cc:193: ssn_state.session_flags = SSNFLAG_NONE;
        self.ssn_state.session_flags = crate::flow::flow::SSNFLAG_NONE;
        // ground flow.cc:195: update_uni_candidacy(prev_session_flags);
        self.update_uni_candidacy(prev_session_flags);
        // ground flow.cc:197: session_state = STREAM_STATE_NONE;
        self.session_state = crate::flow::flow::STREAM_STATE_NONE;
        // ground flow.cc:198: expire_time = 0;
        self.expire_time = 0;
        // ground flow.cc:199: previous_ssn_state = ssn_state;
        self.previous_ssn_state = self.ssn_state;
        // ground flow.cc:203-205: peak_mem_bytes = mem_bytes;
        self.peak_mem_bytes = self.mem_bytes;
    }

    /// ground: `void Flow::update_uni_candidacy(uint32_t prev_session_flags)`
    /// (flow.cc:500-512) — unlinks/relinks the flow from the unidirectional
    /// cache based on block state and two-way traffic.
    pub fn update_uni_candidacy(&mut self, prev_session_flags: u32) {
        // ground flow.cc:502: if (!key or !flow_con) return;
        // DEVIATION: ground key is a const FlowKey* (null unless set); Rust
        // key is by-value, so the null-key leg is always false. The flow_con
        // leg is now reachable via FlowControl::with_flow_con (DEP 4).
        // ground flow.cc:505-506: if (was_blocked()) flow_con->unlink_uni(this);
        // ground flow.cc:508-511: else if ((prev & SSNFLAG_BLOCK) and
        //   (prev & SSNFLAG_SEEN_BOTH) != SSNFLAG_SEEN_BOTH and !two_way_traffic())
        //   flow_con->relink_uni(this);
        if self.was_blocked() {
            // SAFETY: the self-pointer is valid for the duration of the call;
            // ground passes `this` through the same raw path.
            let me = self as *mut Flow;
            crate::flow::flow_control::FlowControl::with_flow_con(|fc| {
                unsafe { (*fc).unlink_uni(me) };
            });
        } else if (prev_session_flags & SSNFLAG_BLOCK) != 0
            && (prev_session_flags & SSNFLAG_SEEN_BOTH) != SSNFLAG_SEEN_BOTH
            && !self.two_way_traffic()
        {
            let me = self as *mut Flow;
            crate::flow::flow_control::FlowControl::with_flow_con(|fc| {
                unsafe { (*fc).relink_uni(me) };
            });
        }
    }

    /// ground: `bool Flow::handle_allowlist()` (flow.cc:514-540) — moves the
    /// flow into the allowlist cache when the allowlist cache is enabled and
    /// the flow is not already in it. Returns true on a successful move.
    /// DEVIATION: ground's `flow_log(...)` leg is a no-op (flow_log not landed).
    pub fn handle_allowlist(&mut self) -> bool {
        // ground flow.cc:516: if (flow_con->get_flow_cache_config().allowlist_cache and !flags.in_allowlist)
        let allowlist_cache = crate::flow::flow_control::FlowControl::with_flow_con(|fc| {
            unsafe { (*fc).get_flow_cache_config().allowlist_cache }
        })
        .unwrap_or(false);

        if allowlist_cache && !self.flags.in_allowlist {
            // ground flow.cc:518: if (flow_con->move_to_allowlist(this))
            let me = self as *mut Flow;
            let moved = crate::flow::flow_control::FlowControl::with_flow_con(|fc| {
                unsafe { (*fc).move_to_allowlist(me) }
            })
            .unwrap_or(false);
            if moved {
                // ground flow.cc:520: flow_log("Flow: flow has been moved to allowlist cache\n");
                // DEVIATION: flow_log not landed — no-op.
                return true;
            }
        }
        false
    }

    /// ground: `void Flow::set_ttl(Packet* p, bool client)` (flow.cc:395-428) —
    /// reads the outermost IP layer's TTL and the packet's inner ip_api TTL,
    /// storing them into the per-direction TTL fields.
    /// DEVIATION: ground is a member function taking Packet*; Rust takes &Packet.
    pub fn set_ttl(&mut self, p: &crate::protocols::packet::Packet, client: bool) {
        // ground flow.cc:397-399: uint8_t inner_ttl = 0, outer_ttl = 0;
        //                          ip::IpApi outer_ip_api; int8_t tmp = 0;
        let mut inner_ttl: u8 = 0;
        let mut outer_ttl: u8 = 0;
        let mut outer_ip_api = crate::protocols::ip_api::IpApi::default();
        let mut curr_layer: i8 = 0;

        // ground flow.cc:400: layer::set_outer_ip_api(p, outer_ip_api, tmp);
        unsafe {
            p.set_outer_ip_api(&mut outer_ip_api, &mut curr_layer);
        }

        // ground flow.cc:409-414: if (outer_ip_api.is_ip()) { outer_ttl = ...; inner_ttl = p->ptrs.ip_api.ttl(); }
        if outer_ip_api.is_ip() {
            // ground: FIXIT-L do we want more than just the outermost and innermost ttl()?
            outer_ttl = unsafe { outer_ip_api.ttl() };
            inner_ttl = unsafe { p.ptrs.ip_api.ttl() };
        }

        // ground flow.cc:416-427: if (client) { outer_client_ttl/inner_client_ttl } else { outer_server_ttl/inner_server_ttl }
        if client {
            self.outer_client_ttl = outer_ttl;
            self.inner_client_ttl = inner_ttl;
        } else {
            self.outer_server_ttl = outer_ttl;
            self.inner_server_ttl = inner_ttl;
        }
    }

    /// ground: `void Flow::clear(bool dump_flow_data = true)` (flow.cc:227-248) —
    /// full teardown: restart, reset state to SETUP, drop session inspectors,
    /// clouseau, gadget, and assistant_gadget.
    pub fn clear(&mut self, dump_flow_data: bool) {
        // ground flow.cc:229: restart(dump_flow_data);
        self.restart(dump_flow_data);
        // ground flow.cc:230: set_state(FlowState::SETUP);
        self.set_state(crate::flow::flow::FlowState::Setup);
        // ground flow.cc:232-236: if (ssn_client) { ssn_client->rem_ref(); ssn_client = nullptr; }
        // DEVIATION: Rust Inspector has no refcount; the rem_ref leg is a no-op.
        if !self.ssn_client.is_null() {
            self.ssn_client = std::ptr::null_mut();
        }
        // ground flow.cc:237-241: if (ssn_server) { ssn_server->rem_ref(); ssn_server = nullptr; }
        if !self.ssn_server.is_null() {
            self.ssn_server = std::ptr::null_mut();
        }
        // ground flow.cc:242-243: if (clouseau) clear_clouseau();
        if !self.clouseau.is_null() {
            self.clear_clouseau();
        }
        // ground flow.cc:245-246: if (gadget) clear_gadget();
        if !self.gadget.is_null() {
            self.clear_gadget();
        }
    }

    /// ground: `void Flow::clear_clouseau()` (flow.h:349-353) — drops the
    /// clouseau inspector. DEVIATION: ground calls rem_ref; Rust Inspector has
    /// no refcount, so the leg is a no-op.
    pub fn clear_clouseau(&mut self) {
        // ground flow.h:351: clouseau->rem_ref();
        // ground flow.h:352: clouseau = nullptr;
        self.clouseau = std::ptr::null_mut();
    }

    /// ground: `void Flow::clear_gadget()` (flow.h:372-379) — drops the gadget
    /// and (if present) the assistant_gadget. DEVIATION: ground calls
    /// pin_survivor_flow_data + release_gadget; Rust Inspector has no refcount
    /// and survivor-flow-data pinning is not wired, so the legs are no-ops.
    pub fn clear_gadget(&mut self) {
        // ground flow.h:374-375: if (gadget) pin_survivor_flow_data(*gadget);
        // ground flow.h:376: release_gadget();
        // DEVIATION: pin_survivor_flow_data + release_gadget not wired.
        self.gadget = std::ptr::null_mut();
        // ground flow.h:377-378: if (assistant_gadget != nullptr) clear_assistant_gadget();
        if !self.assistant_gadget.is_null() {
            self.clear_assistant_gadget();
        }
    }

    /// ground: `void Flow::clear_assistant_gadget()` (flow.h:388-392) — drops
    /// the assistant_gadget inspector. DEVIATION: ground calls rem_ref; Rust
    /// Inspector has no refcount, so the leg is a no-op.
    pub fn clear_assistant_gadget(&mut self) {
        // ground flow.h:390: assistant_gadget->rem_ref();
        // ground flow.h:391: assistant_gadget = nullptr;
        self.assistant_gadget = std::ptr::null_mut();
    }

    /// ground: `void Flow::set_mpls_layer_per_dir(const Packet* p)` (flow.cc:429-445) —
    /// copies the MPLS layer from the packet into the per-direction field.
    /// DEVIATION: ground allocates with new Layer + new uint8_t[]; Rust uses Box::leak.
    pub fn set_mpls_layer_per_dir(&mut self, p: &crate::protocols::packet::Packet) {
        // ground flow.cc:431: const Layer* mpls_lyr = layer::get_mpls_layer(p);
        let mpls_lyr = match p.get_mpls_layer() {
            Some(l) => l,
            None => return,
        };
        // ground flow.cc:433-434: if ( !mpls_lyr || !(mpls_lyr->start) ) return;
        unsafe {
            if (*mpls_lyr).start.is_null() {
                return;
            }
            // ground flow.cc:436: Layer*& mpls_layer = (p->packet_flags & PKT_FROM_CLIENT) ? mpls_client : mpls_server;
            let is_client = (p.packet_flags & crate::protocols::packet::PKT_FROM_CLIENT) != 0;
            // ground flow.cc:437-444: if ( !mpls_layer ) { allocate + copy }
            if is_client && self.mpls_client.is_null() {
                let mut layer = Box::new(crate::protocols::layer::Layer {
                    start: std::ptr::null(),
                    prot_id: (*mpls_lyr).prot_id,
                    length: (*mpls_lyr).length,
                });
                // DEVIATION: ground uses new uint8_t[length] + memcpy; Rust uses Vec::leak.
                let mut buf = vec![0u8; (*mpls_lyr).length as usize];
                std::ptr::copy_nonoverlapping((*mpls_lyr).start, buf.as_mut_ptr(), (*mpls_lyr).length as usize);
                layer.start = buf.as_mut_ptr() as *const u8;
                std::mem::forget(buf);  // prevent drop; leak the allocation
                self.mpls_client = Box::into_raw(layer);
            } else if !is_client && self.mpls_server.is_null() {
                let mut layer = Box::new(crate::protocols::layer::Layer {
                    start: std::ptr::null(),
                    prot_id: (*mpls_lyr).prot_id,
                    length: (*mpls_lyr).length,
                });
                let mut buf = vec![0u8; (*mpls_lyr).length as usize];
                std::ptr::copy_nonoverlapping((*mpls_lyr).start, buf.as_mut_ptr(), (*mpls_lyr).length as usize);
                layer.start = buf.as_mut_ptr() as *const u8;
                std::mem::forget(buf);  // prevent drop; leak the allocation
                self.mpls_server = Box::into_raw(layer);
            }
        }
    }

    /// ground: `Layer* Flow::get_mpls_layer_per_dir(bool client)` (flow.cc:447-453) —
    /// returns the per-direction MPLS layer.
    pub fn get_mpls_layer_per_dir(&self, client: bool) -> *mut crate::protocols::layer::Layer {
        if client { self.mpls_client } else { self.mpls_server }
    }

    /// ground: `void Flow::set_client(Inspector* ins)` (flow.h:323-330) —
    /// sets the client-direction session inspector. DEVIATION: ground calls
    /// rem_ref/add_ref; Rust Inspector has no refcount, so those legs are no-ops.
    pub fn set_client(&mut self, ins: *mut crate::framework::inspector::Inspector) {
        // ground flow.h:325-326: if (ssn_client) ssn_client->rem_ref();
        // ground flow.h:327: ssn_client = ins;
        self.ssn_client = ins;
        // ground flow.h:328-329: if (ssn_client) ssn_client->add_ref();
    }

    /// ground: `void Flow::set_server(Inspector* ins)` (flow.h:332-339) —
    /// sets the server-direction session inspector. DEVIATION: ground calls
    /// rem_ref/add_ref; Rust Inspector has no refcount, so those legs are no-ops.
    pub fn set_server(&mut self, ins: *mut crate::framework::inspector::Inspector) {
        // ground flow.h:334-335: if (ssn_server) ssn_server->rem_ref();
        // ground flow.h:336: ssn_server = ins;
        self.ssn_server = ins;
        // ground flow.h:337-338: if (ssn_server) ssn_server->add_ref();
    }

    /// ground: `void Flow::set_clouseau(Inspector* ins)` (flow.h:341-346) —
    /// sets the clouseau (service identifier) inspector. DEVIATION: ground
    /// calls rem_ref/add_ref; Rust Inspector has no refcount, so those legs
    /// are no-ops. NOTE: ground has a null-deref bug here — it calls
    /// `clouseau->add_ref()` unconditionally after assignment; Rust avoids
    /// this by not calling any method on the pointer.
    pub fn set_clouseau(&mut self, ins: *mut crate::framework::inspector::Inspector) {
        // ground flow.h:343-344: if (clouseau) clouseau->rem_ref();
        // ground flow.h:345: clouseau = ins;
        self.clouseau = ins;
        // ground flow.h:346: clouseau->add_ref(); — null-deref bug in ground; not replicated
    }

    /// ground: `bool Flow::searching_for_service()` (flow.h:355-358) —
    /// returns true if a clouseau inspector is attached.
    pub fn searching_for_service(&self) -> bool {
        // ground flow.h:357: return clouseau != nullptr;
        !self.clouseau.is_null()
    }

    /// ground: `void Flow::set_gadget(Inspector* ins)` (flow.h:360-370) —
    /// sets the gadget (service handler) inspector. DEVIATION: ground calls
    /// pin_survivor_flow_data + release_gadget on the old gadget; Rust
    /// Inspector has no refcount and survivor-flow-data pinning is not wired,
    /// so those legs are no-ops.
    pub fn set_gadget(&mut self, ins: *mut crate::framework::inspector::Inspector) {
        // ground flow.h:362-367: if (gadget) { pin_survivor_flow_data(*gadget); release_gadget(); }
        // DEVIATION: pin_survivor_flow_data + release_gadget not wired.
        // ground flow.h:368: gadget = ins;
        self.gadget = ins;
        // ground flow.h:369-370: if (gadget) gadget->add_ref();
    }

    /// ground: `void Flow::set_assistant_gadget(Inspector* ins)` (flow.h:381-387) —
    /// sets the assistant_gadget inspector. DEVIATION: ground calls rem_ref/add_ref;
    /// Rust Inspector has no refcount, so those legs are no-ops.
    pub fn set_assistant_gadget(&mut self, ins: *mut crate::framework::inspector::Inspector) {
        // ground flow.h:383-384: if (assistant_gadget) assistant_gadget->rem_ref();
        // ground flow.h:385: assistant_gadget = ins;
        self.assistant_gadget = ins;
        // ground flow.h:386: assistant_gadget->add_ref();
    }

    /// ground: `void Flow::set_data(Inspector* pd)` (flow.h:395-401) — sets
    /// the protocol decoder inspector. DEVIATION: ground calls rem_ref/add_ref;
    /// Rust Inspector has no refcount, so those legs are no-ops. NOTE: ground
    /// has a null-deref bug here — it calls `data->add_ref()` unconditionally
    /// after assignment; Rust avoids this by not calling any method on the pointer.
    pub fn set_data(&mut self, pd: *mut crate::framework::inspector::Inspector) {
        // ground flow.h:397-398: if (data) data->rem_ref();
        // ground flow.h:399: data = pd;
        self.data = pd;
        // ground flow.h:400: data->add_ref(); — null-deref bug in ground; not replicated
    }

    /// ground: `void Flow::clear_data()` (flow.h:403-407) — drops the protocol
    /// decoder inspector. DEVIATION: ground calls rem_ref; Rust Inspector has
    /// no refcount, so the leg is a no-op.
    pub fn clear_data(&mut self) {
        // ground flow.h:405: data->rem_ref();
        // ground flow.h:406: data = nullptr;
        self.data = std::ptr::null_mut();
    }

    /// ground: `void Flow::set_deferred_trust(unsigned mod_id, bool on)`
    /// (flow.h:430-431) — begins or ends deferred trust for a module.
    pub fn set_deferred_trust(&mut self, mod_id: u32, on: bool) {
        // ground flow.h:431: deferred_trust.set_deferred_trust(mod_id, on);
        self.deferred_trust.set_deferred_trust(mod_id, on);
    }

    /// ground: `bool Flow::cannot_trust() const` (flow.h:433-434) —
    /// returns true if trust is currently deferred.
    pub fn cannot_trust(&self) -> bool {
        // ground flow.h:434: return deferred_trust.is_active();
        self.deferred_trust.is_active()
    }

    /// ground: `bool Flow::try_trust()` (flow.h:436-437) — attempts to trust
    /// the session; returns true if trust was granted.
    pub fn try_trust(&mut self) -> bool {
        // ground flow.h:437: return deferred_trust.try_trust();
        self.deferred_trust.try_trust()
    }

    /// ground: `void Flow::stop_deferring_trust()` (flow.h:439-440) —
    /// clears the deferred trust state.
    pub fn stop_deferring_trust(&mut self) {
        // ground flow.h:440: deferred_trust.clear();
        self.deferred_trust.clear();
    }

    /// ground: `bool Flow::trust_is_deferred() const` (flow.h:449-450) —
    /// returns true if trust is currently deferred.
    pub fn trust_is_deferred(&self) -> bool {
        // ground flow.h:450: return deferred_trust.is_deferred();
        self.deferred_trust.is_deferred()
    }

    /// ground: `void Flow::init(PktType type)` (flow.cc:106-117) — sets the
    /// packet type, clears bitop, and (when HA is active) allocates a
    /// FlowHAState and records the previous session state.
    pub fn init(&mut self, pkt_type: crate::framework::decode_data::PktType) {
        // ground flow.cc:108: pkt_type = type;
        self.pkt_type = pkt_type as u8;
        // ground flow.cc:109: bitop = nullptr;
        self.bitop = std::ptr::null_mut();
        // ground flow.cc:111-115: if (HighAvailabilityManager::active())
        //   { ha_state = new FlowHAState; previous_ssn_state = ssn_state; }
        if crate::flow::ha::HighAvailabilityManager::active() {
            // ground: ha_state = new FlowHAState; (flow.cc:113) — heap-allocate
            // a fresh FlowHAState (Default zeroes all three fields; the ground
            // in-class init state = NEW | NEW_SESSION (ha.h:87) is a documented
            // deviation — FlowHAState::default() keeps state = 0 pending the
            // full HA port).
            // SAFETY (house leak convention): ground frees this in ~Flow via
            // `delete ha_state` (flow.cc:90), but Rust Flow objects are
            // Box::into_raw'd (flow_cache.rs:364) and deliberately leaked —
            // Rust has no Flow Drop/free path (see remove(): "delete flow; //
            // DEVIATION: Rust does not free here"). The allocated box is
            // therefore leaked, mirroring the house convention for the Flow
            // itself. No double-free is possible: nothing frees ha_state.
            self.ha_state = Box::into_raw(Box::new(crate::flow::ha::FlowHAState::default()));
            // ground: previous_ssn_state = ssn_state;
            self.previous_ssn_state = self.ssn_state;
        }
        // ground flow.cc:116-117: assert(!mpls_client); assert(!mpls_server);
        debug_assert!(self.mpls_client.is_null());
        debug_assert!(self.mpls_server.is_null());
    }

    /// ground: `void Flow::swap_roles()` (flow.cc:478-491) — swaps the
    /// client/server halves of the flow (stats, MPLS, IPs, interfaces, groups,
    /// ports, TTLs) and flips the client_initiated flag.
    pub fn swap_roles(&mut self) {
        // ground flow.cc:480: std::swap(flowstats.client_pkts, flowstats.server_pkts);
        std::mem::swap(&mut self.flowstats.client_pkts, &mut self.flowstats.server_pkts);
        // ground flow.cc:481: std::swap(flowstats.client_bytes, flowstats.server_bytes);
        std::mem::swap(&mut self.flowstats.client_bytes, &mut self.flowstats.server_bytes);
        // ground flow.cc:482: std::swap(mpls_client, mpls_server);
        std::mem::swap(&mut self.mpls_client, &mut self.mpls_server);
        // ground flow.cc:483: std::swap(client_ip, server_ip);
        std::mem::swap(&mut self.client_ip, &mut self.server_ip);
        // ground flow.cc:484: std::swap(client_intf, server_intf);
        std::mem::swap(&mut self.client_intf, &mut self.server_intf);
        // ground flow.cc:485: std::swap(client_group, server_group);
        std::mem::swap(&mut self.client_group, &mut self.server_group);
        // ground flow.cc:486: std::swap(client_port, server_port);
        std::mem::swap(&mut self.client_port, &mut self.server_port);
        // ground flow.cc:487: std::swap(inner_client_ttl, inner_server_ttl);
        std::mem::swap(&mut self.inner_client_ttl, &mut self.inner_server_ttl);
        // ground flow.cc:488: std::swap(outer_client_ttl, outer_server_ttl);
        std::mem::swap(&mut self.outer_client_ttl, &mut self.outer_server_ttl);
        // ground flow.cc:489: flags.client_initiated = !flags.client_initiated;
        self.flags.client_initiated = !self.flags.client_initiated;
    }

    /// ground: void set_block_flags(uint32_t drop_flags) - flow.cc
    /// Rust: stub - updates session_flags, defers update_uni_candidacy
    pub fn set_block_flags(&mut self, drop_flags: u32) {
        // ground: const uint32_t prev_session_flags = ssn_state.session_flags;
        // ground: ssn_state.session_flags |= drop_flags;
        // ground: update_uni_candidacy(prev_session_flags);
        self.ssn_state.session_flags |= drop_flags;
        // Note: update_uni_candidacy omitted - needs key and flow_con
    }

    /// ground: `virtual void disable_inspection()` (flow.h:407-408)
    /// Body: `flags.disable_inspect = true;`
    pub fn disable_inspection(&mut self) {
        self.flags.disable_inspect = true;
    }

    /// ground: `bool is_inspection_disabled() const` (flow.h:412-413)
    /// Body: `return flags.disable_inspect;`
    pub fn is_inspection_disabled(&self) -> bool {
        self.flags.disable_inspect
    }

    /// ground: `void set_default_session_timeout(uint32_t dst, bool force)` (flow.h:418-421)
    /// Body: if (force || (default_session_timeout == 0)) default_session_timeout = dst;
    pub fn set_default_session_timeout(&mut self, dst: u32, force: bool) {
        if force || (self.default_session_timeout == 0) {
            self.default_session_timeout = dst;
        }
    }

    /// ground: `bool full_inspection() const` (flow.h:311-312)
    /// Body: `(flow_state <= FlowState::INSPECT) and !is_inspection_disabled()`
    pub fn full_inspection(&self) -> bool {
        self.flow_state as u8 <= FlowState::Inspect as u8 && !self.is_inspection_disabled()
    }

    /// ground: `void trust()` (flow.cc:249-255)
    /// Body: `set_ignore_direction(SSN_DIR_BOTH); set_state(FlowState::ALLOW);
    ///        disable_inspection();`
    /// DEVIATION: SSN_DIR_BOTH (0x03) passed as i8 to match the Rust
    /// set_ignore_direction signature (ground char).
    pub fn trust(&mut self) {
        self.set_ignore_direction(
            crate::stream::tcp::tcp_session::SSN_DIR_BOTH as i8,
        );
        self.set_state(FlowState::Allow);
        self.disable_inspection();
    }

    /// ground: void set_state(FlowState fs) (flow.h:314-320, inline)
    /// DEV: inspected_packet_count leg deferred (flowstats not ported).
    pub fn set_state(&mut self, fs: FlowState) {
        self.flow_state = fs;
        // ground: if (fs > FlowState::INSPECT) { inspected_packet_count = min(...); }
        // DEFERRED: flowstats.client_pkts + server_pkts not ported.
    }

    /// ground: `uint16_t get_inspected_packet_count() const` (flow.h:456-460)
    /// Body: `return inspected_packet_count ? inspected_packet_count
    ///        : min(flowstats.client_pkts + server_pkts, UINT16_MAX);`
    /// DEVIATION: flowstats leg omitted — returns inspected_packet_count only
    /// (0 when unset), since flowstats is not ported.
    pub fn get_inspected_packet_count(&self) -> u16 {
        self.inspected_packet_count
    }

    /// ground: `void add_inspection_duration(const uint64_t& duration)` (flow.h:462-467)
    /// Body: `if (inspected_packet_count != 0) return; inspection_duration += duration;`
    pub fn add_inspection_duration(&self, duration: u64) {
        if self.inspected_packet_count != 0 {
            return;
        }
        self.inspection_duration
            .fetch_add(duration, std::sync::atomic::Ordering::Relaxed);
    }

    /// ground: `uint64_t get_inspection_duration() const` (flow.h:469-475)
    /// Body: `return clock_usecs(inspection_duration.load());` (USE_TSC_CLOCK)
    ///       else `return inspection_duration.load();`
    /// DEVIATION: raw load (no TSC clock conversion) — Rust has no clock_usecs.
    pub fn get_inspection_duration(&self) -> u64 {
        self.inspection_duration.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// ground: `uint64_t Flow::fetch_add_inspection_duration()` (flow.cc:257-275) —
    /// fetches the current inspection duration, adding the elapsed time since the
    /// last inspection start if a packet context is available.
    /// DEVIATION: ground calls DetectionEngine::get_context() which requires a
    /// DetectionEngineRuntime; Flow cannot reach it. The leg is omitted and the
    /// function returns the current duration unchanged.
    pub fn fetch_add_inspection_duration(&mut self) -> u64 {
        // ground flow.cc:259-260: if (inspected_packet_count != 0) return get_inspection_duration();
        if self.inspected_packet_count != 0 {
            return self.get_inspection_duration();
        }
        // ground flow.cc:262: auto c = DetectionEngine::get_context();
        // DEVIATION: DetectionEngine::get_context() requires DetectionEngineRuntime;
        // the leg is omitted (same blocker as restart's onload leg).
        // ground flow.cc:264-270: if (c and c->packet and c->packet->inspection_started_timestamp) { ... }
        // DEVIATION: omitted — no reachable packet context.
        // ground flow.cc:272: return get_inspection_duration();
        self.get_inspection_duration()
    }

    // ---- FlowCache-required methods (ground flow.h / flow.cc) ----

    /// ground: `void set_idle_timeout(uint32_t timeout)` (flow.h:453-456)
    pub fn set_idle_timeout(&mut self, timeout: u32) {
        self.idle_timeout = timeout;
    }

    /// ground: `void set_expire(const Packet* p, uint64_t timeout)` (flow.cc:378-382)
    /// Body: expire_time = (uint64_t)p->pkth->ts.tv_sec + timeout; (flow.cc:381)
    /// DEVIATION: null pkth guard added (ground dereferences unconditionally).
    pub fn set_expire(&mut self, p: &crate::protocols::packet::Packet, timeout: u64) {
        if p.pkth.is_null() {
            return;
        }
        let tv_sec = unsafe { (*p.pkth).ts_sec };
        self.expire_time = tv_sec as u64 + timeout;
    }

    /// ground: `bool expired(const Packet* p) const` (flow.cc:384-393)
    /// Body: if (!expire_time) return false;
    ///       if ((uint64_t)p->pkth->ts.tv_sec > expire_time) return true;
    ///       return false;
    /// DEVIATION: null pkth guard added (ground dereferences unconditionally).
    pub fn expired(&self, p: &crate::protocols::packet::Packet) -> bool {
        if self.expire_time == 0 {
            return false;
        }
        if p.pkth.is_null() {
            return false;
        }
        let tv_sec = unsafe { (*p.pkth).ts_sec };
        (tv_sec as u64) > self.expire_time
    }

    /// ground: `uint32_t clear_session_state(uint32_t state_mask)` (flow.h:271-272)
    /// Clears the specified session state flags.
    pub fn clear_session_state(&mut self, state_mask: u32) -> u32 {
        self.session_state &= !state_mask as u16;
        self.session_state as u32
    }

    /// ground: `void Flow::set_client_initiate(Packet* p)` (flow.cc:305-319)
    /// Body: REV_FLOW -> is_from_server(); track_on_syn -> is_from_client();
    /// SYN-ACK -> is_from_server(); else is_from_client().
    /// DEVIATION: pkth null-guard added (ground dereferences unconditionally).
    pub fn set_client_initiate(&mut self, p: &mut crate::protocols::packet::Packet) {
        use crate::packet_io::sfdaq::DAQ_PKT_FLAG_REV_FLOW;
        if !p.pkth.is_null() {
            let flags = unsafe { (*p.pkth).flags };
            if flags & DAQ_PKT_FLAG_REV_FLOW != 0 {
                self.flags.client_initiated = p.is_from_server();
                return;
            }
        }
        // track_on_syn leg: read live conf; fall back to false if unset.
        let track_on_syn = crate::main::snort_configp::SnortConfig::get_conf()
            .map(|sc| sc.borrow().track_on_syn())
            .unwrap_or(false);
        if track_on_syn {
            self.flags.client_initiated = p.is_from_client();
        } else if p.is_tcp() && !p.ptrs.tcph.is_null() {
            // ground: p->is_tcp() and p->ptrs.tcph->is_syn_ack()
            let syn_ack = unsafe { (*p.ptrs.tcph).is_syn_ack() };
            self.flags.client_initiated = if syn_ack { p.is_from_server() } else { p.is_from_client() };
        } else {
            self.flags.client_initiated = p.is_from_client();
        }
    }

    /// ground: `void Flow::set_direction(Packet* p)` (flow.cc:321-375)
    /// Compares the packet's src/dst address against client_ip (fast_eq4 for v4,
    /// fast_eq6 for v6) and sets PKT_FROM_CLIENT / PKT_FROM_SERVER on the packet's
    /// packet_flags. For TCP/UDP the direction also consults client_port vs the
    /// packet's src/dst port; for other protocol types the source-address match
    /// alone decides.
    /// DEVIATION: get_src()/get_dst() return Option<&SfIp> in Rust (ground returns
    /// a raw pointer assumed non-null); the None arms fall through to no flag set.
    pub fn set_direction(&self, p: &mut crate::protocols::packet::Packet) {
        let ip_api = &p.ptrs.ip_api;
        let pkt_type = p.r#type();
        let is_tcp_udp = pkt_type == crate::framework::decode_data::PktType::Tcp
            || pkt_type == crate::framework::decode_data::PktType::Udp;

        if ip_api.is_ip4() {
            if let Some(src) = ip_api.get_src() {
                if src.fast_eq4(&self.client_ip) {
                    if !is_tcp_udp {
                        p.packet_flags |= crate::protocols::packet::PKT_FROM_CLIENT;
                    } else if p.ptrs.sp == self.client_port {
                        p.packet_flags |= crate::protocols::packet::PKT_FROM_CLIENT;
                    } else {
                        p.packet_flags |= crate::protocols::packet::PKT_FROM_SERVER;
                    }
                }
            } else if let Some(dst) = ip_api.get_dst() {
                if dst.fast_eq4(&self.client_ip) {
                    if !is_tcp_udp {
                        p.packet_flags |= crate::protocols::packet::PKT_FROM_SERVER;
                    } else if p.ptrs.dp == self.client_port {
                        p.packet_flags |= crate::protocols::packet::PKT_FROM_SERVER;
                    } else {
                        p.packet_flags |= crate::protocols::packet::PKT_FROM_CLIENT;
                    }
                }
            }
        } else {
            // ground: else /* IS_IP6(p) */ (flow.cc:352)
            if let Some(src) = ip_api.get_src() {
                if src.fast_eq6(&self.client_ip) {
                    if !is_tcp_udp {
                        p.packet_flags |= crate::protocols::packet::PKT_FROM_CLIENT;
                    } else if p.ptrs.sp == self.client_port {
                        p.packet_flags |= crate::protocols::packet::PKT_FROM_CLIENT;
                    } else {
                        p.packet_flags |= crate::protocols::packet::PKT_FROM_SERVER;
                    }
                }
            } else if let Some(dst) = ip_api.get_dst() {
                if dst.fast_eq6(&self.client_ip) {
                    if !is_tcp_udp {
                        p.packet_flags |= crate::protocols::packet::PKT_FROM_SERVER;
                    } else if p.ptrs.dp == self.client_port {
                        p.packet_flags |= crate::protocols::packet::PKT_FROM_SERVER;
                    } else {
                        p.packet_flags |= crate::protocols::packet::PKT_FROM_CLIENT;
                    }
                }
            }
        }
    }

    /// ground: `void Flow::markup_packet_flags(Packet* p)` (flow.cc:282-303)
    /// Stamps the packet's packet_flags from the flow's session_flags:
    /// - not ESTABLISHED: set PKT_STREAM_UNEST_UNI unless both SEEN_SERVER and
    ///   SEEN_CLIENT are set; set PKT_TCP_PSEUDO_EST if TCP_PSEUDO_EST is set.
    /// - ESTABLISHED: set PKT_STREAM_EST and clear PKT_STREAM_UNEST_UNI.
    pub fn markup_packet_flags(&self, p: &mut crate::protocols::packet::Packet) {
        let sf = self.ssn_state.session_flags;
        if (sf & SSNFLAG_ESTABLISHED) != SSNFLAG_ESTABLISHED {
            if (sf & (SSNFLAG_SEEN_SERVER | SSNFLAG_SEEN_CLIENT))
                != (SSNFLAG_SEEN_SERVER | SSNFLAG_SEEN_CLIENT)
            {
                p.packet_flags |= crate::protocols::packet::PKT_STREAM_UNEST_UNI;
            }
            if (sf & SSNFLAG_TCP_PSEUDO_EST) == SSNFLAG_TCP_PSEUDO_EST {
                p.packet_flags |= crate::protocols::packet::PKT_TCP_PSEUDO_EST;
            }
        } else {
            p.packet_flags |= crate::protocols::packet::PKT_STREAM_EST;
            if p.packet_flags & crate::protocols::packet::PKT_STREAM_UNEST_UNI != 0 {
                p.packet_flags ^= crate::protocols::packet::PKT_STREAM_UNEST_UNI;
            }
        }
    }

    /// ground: `uint32_t get_session_flags() const` (flow.h:263-264)
    /// Body: `return ssn_state.session_flags;`
    pub fn get_session_flags(&self) -> u32 {
        self.ssn_state.session_flags
    }

    /// ground: `uint32_t update_session_flags(uint32_t ssn_flags)` (flow.h:257-258)
    /// Body: `return ssn_state.session_flags = ssn_flags;`
    pub fn update_session_flags(&mut self, ssn_flags: u32) -> u32 {
        self.ssn_state.session_flags = ssn_flags;
        self.ssn_state.session_flags
    }

    /// ground: `uint32_t set_session_flags(uint32_t ssn_flags)` (flow.h:260-261)
    /// Body: `return ssn_state.session_flags |= ssn_flags;`
    pub fn set_session_flags(&mut self, ssn_flags: u32) -> u32 {
        self.ssn_state.session_flags |= ssn_flags;
        self.ssn_state.session_flags
    }

    /// ground: `uint32_t clear_session_flags(uint32_t ssn_flags)` (flow.h:266-267)
    /// Body: `return ssn_state.session_flags &= ~ssn_flags;`
    pub fn clear_session_flags(&mut self, ssn_flags: u32) -> u32 {
        self.ssn_state.session_flags &= !ssn_flags;
        self.ssn_state.session_flags
    }

    /// ground: `bool get_attr(const std::string& attr_key, T& val) const` (flow.h:228-229)
    /// Body: `return stash.get(attr_key, val);`
    /// DEVIATION: ground is a C++ template over T; Rust provides typed getters
    /// (get_i32/get_u32/get_string/get_generic) on FlowStash. This face covers
    /// the string variant, the most common use.
    pub fn get_attr_string(&self, attr_key: &str) -> Option<String> {
        self.stash.get_string(attr_key)
    }

    /// ground: `void set_attr(const std::string& attr_key, const std::string& val)` (flow.h:233-234)
    /// Body: `stash.store(attr_key, val);`
    pub fn set_attr_string(&mut self, attr_key: &str, val: &str) {
        self.stash.store_string(attr_key, val);
    }

    /// ground: `bool set_attr(const snort::SfIp& ip, const SnortConfig* sc = nullptr)` (flow.h:237-238)
    /// Body: `return stash.store(ip, sc);`
    pub fn set_attr_sfip(&mut self, ip: &crate::sfip::sf_ip::SfIp, sc: *const crate::main::snort_configp::SnortConfig) -> bool {
        self.stash.store_sfip(ip, sc)
    }

    /// ground: `bool two_way_traffic() const` (flow.h:287-288)
    /// Body: `(ssn_state.session_flags & SSNFLAG_SEEN_BOTH) == SSNFLAG_SEEN_BOTH`
    pub fn two_way_traffic(&self) -> bool {
        (self.ssn_state.session_flags & SSNFLAG_SEEN_BOTH) == SSNFLAG_SEEN_BOTH
    }

    /// ground: `void set_proxied()` (flow.h:294-295)
    /// Body: `ssn_state.session_flags |= SSNFLAG_PROXIED;`
    pub fn set_proxied(&mut self) {
        self.ssn_state.session_flags |= SSNFLAG_PROXIED;
    }

    /// ground: `bool is_proxied() const` (flow.h:297-298)
    /// Body: `(ssn_state.session_flags & SSNFLAG_PROXIED) != 0`
    pub fn is_proxied(&self) -> bool {
        (self.ssn_state.session_flags & SSNFLAG_PROXIED) != 0
    }

    /// ground: `bool is_stream() const` (flow.h:300-301)
    /// Body: `return pkt_type == PktType::TCP or pkt_type == PktType::USER;`
    pub fn is_stream(&self) -> bool {
        self.pkt_type == crate::framework::decode_data::PktType::Tcp as u8
            || self.pkt_type == crate::framework::decode_data::PktType::User as u8
    }

    /// ground: `void block()` (flow.h:303-304)
    /// Body: `set_block_flags(SSNFLAG_BLOCK);`
    pub fn block(&mut self) {
        self.set_block_flags(SSNFLAG_BLOCK);
    }

    /// ground: `bool Flow::is_direction_aborted(bool from_client) const` (flow.cc:462-470)
    /// Body: session_flags & SSNFLAG_ABORT_SERVER (from client) or
    /// SSNFLAG_ABORT_CLIENT (from server).
    pub fn is_direction_aborted(&self, from_client: bool) -> bool {
        let session_flags = self.get_session_flags();
        if from_client {
            (session_flags & SSNFLAG_ABORT_SERVER) != 0
        } else {
            (session_flags & SSNFLAG_ABORT_CLIENT) != 0
        }
    }

    /// ground: `void set_hard_expiration()` (flow.h:427-429)
    pub fn set_hard_expiration(&mut self) {
        self.ssn_state.session_flags |= SSNFLAG_HARD_EXPIRATION;
    }

    /// ground: `bool is_hard_expiration() const` (flow.h:425)
    pub fn is_hard_expiration(&self) -> bool {
        (self.ssn_state.session_flags & SSNFLAG_HARD_EXPIRATION) != 0
    }

    /// ground: `bool Flow::is_pdu_inorder(uint8_t dir) const`
    /// (flow.cc:455-460)
    /// Body: ((session != nullptr) && session->is_sequenced(dir) &&
    ///        (session->missing_in_reassembled(dir) == SSN_MISSING_NONE) &&
    ///        !(ssn_state.session_flags & SSNFLAG_MIDSTREAM))
    /// SSN_MISSING_NONE = 0x00 (tcp_session.rs:219).
    pub fn is_pdu_inorder(&self, dir: u8) -> bool {
        if self.session.is_null() {
            return false;
        }
        let session = unsafe { &*self.session };
        session.is_sequenced(dir)
            && session.missing_in_reassembled(dir) == 0  // SSN_MISSING_NONE (session.rs:168)
            && (self.ssn_state.session_flags & SSNFLAG_MIDSTREAM) == 0
    }

    /// ground: `bool is_suspended() const` (flow.h:415-417)
    /// DEV: ground reads `context_chain.front().is_suspended()`; Rust uses
    /// the `suspended` bool stand-in field (IpsContextChain un-landed).
    pub fn is_suspended(&self) -> bool {
        self.suspended
    }

    /// ground: `size_t get_mem_usage() const` (flow.h:245)
    pub fn get_mem_usage(&self) -> usize {
        self.mem_bytes
    }

    /// ground: `size_t get_peak_mem_usage() const` (flow.h:255)
    pub fn get_peak_mem_usage(&self) -> usize {
        self.peak_mem_bytes
    }

    /// ground: `void update_mem_usage(size_t usage)` (flow.h:247-249)
    pub fn update_mem_usage(&mut self, usage: usize) {
        self.mem_bytes = usage;
        if usage > self.peak_mem_bytes {
            self.peak_mem_bytes = usage;
        }
    }

    /// ground: `void add_mem(size_t bytes)` (flow.h:242-246)
    /// Body: mem_bytes += bytes; if (mem_bytes > peak_mem_bytes) peak_mem_bytes = mem_bytes;
    pub fn add_mem(&mut self, bytes: usize) {
        self.mem_bytes += bytes;
        if self.mem_bytes > self.peak_mem_bytes {
            self.peak_mem_bytes = self.mem_bytes;
        }
    }

    /// ground: `void sub_mem(size_t bytes)` (flow.h:248-252)
    /// Body: assert(bytes + sizeof(Flow) <= mem_bytes);
    ///       mem_bytes -= (bytes <= mem_bytes) ? bytes : mem_bytes;
    /// DEVIATION: the ground assert is preserved via debug_assert (panics in debug,
    /// no-op in release, matching a non-fatal check).
    pub fn sub_mem(&mut self, bytes: usize) {
        debug_assert!(bytes + std::mem::size_of::<Flow>() <= self.mem_bytes);
        self.mem_bytes -= if bytes <= self.mem_bytes { bytes } else { self.mem_bytes };
    }

    /// ground: `int get_ignore_direction() const` (flow.h:277-278)
    /// Body: `return ssn_state.ignore_direction;`
    pub fn get_ignore_direction(&self) -> i8 {
        self.ssn_state.ignore_direction
    }

    /// ground: `int set_ignore_direction(char ignore_direction)` (flow.h:280-283)
    /// Body: ssn_state.ignore_direction = ignore_direction; return it.
    pub fn set_ignore_direction(&mut self, ignore_direction: i8) -> i8 {
        self.ssn_state.ignore_direction = ignore_direction;
        self.ssn_state.ignore_direction
    }

    /// ground: `void Flow::set_to_client_detection(bool enable)` (flow.h:621-626) —
    /// enables or disables client-direction detection via SSNFLAG_NO_DETECT_TO_CLIENT.
    pub fn set_to_client_detection(&mut self, enable: bool) {
        // ground flow.h:623-624: if (enable) ssn_state.session_flags &= ~SSNFLAG_NO_DETECT_TO_CLIENT;
        // ground flow.h:625-626: else ssn_state.session_flags |= SSNFLAG_NO_DETECT_TO_CLIENT;
        if enable {
            self.ssn_state.session_flags &= !crate::flow::flow::SSNFLAG_NO_DETECT_TO_CLIENT;
        } else {
            self.ssn_state.session_flags |= crate::flow::flow::SSNFLAG_NO_DETECT_TO_CLIENT;
        }
    }

    /// ground: `void Flow::set_to_server_detection(bool enable)` (flow.h:628-633) —
    /// enables or disables server-direction detection via SSNFLAG_NO_DETECT_TO_SERVER.
    pub fn set_to_server_detection(&mut self, enable: bool) {
        // ground flow.h:630-631: if (enable) ssn_state.session_flags &= ~SSNFLAG_NO_DETECT_TO_SERVER;
        // ground flow.h:632-633: else ssn_state.session_flags |= SSNFLAG_NO_DETECT_TO_SERVER;
        if enable {
            self.ssn_state.session_flags &= !crate::flow::flow::SSNFLAG_NO_DETECT_TO_SERVER;
        } else {
            self.ssn_state.session_flags |= crate::flow::flow::SSNFLAG_NO_DETECT_TO_SERVER;
        }
    }

    /// ground: `void Flow::set_service(Packet*, const char* new_service)`
    /// (flow.cc:472-477) — sets the service name string and publishes a
    /// FLOW_SERVICE_CHANGE event via the DataBus.
    /// DEVIATION: ground stores a raw C string pointer; Rust stores the pointer
    /// as-is (no ownership). The DataBus publish leg uses the existing
    /// placeholder publish method (no-op).
    pub fn set_service(&mut self, pkt: *mut crate::protocols::packet::Packet, new_service: *const std::os::raw::c_char) {
        // ground flow.cc:474: service = new_service;
        self.service = new_service;
        // ground flow.cc:475: DataBus::publish(intrinsic_pub_id, IntrinsicEventIds::FLOW_SERVICE_CHANGE, pkt);
        // DEVIATION: DataBus::publish is a placeholder (no-op); intrinsic_pub_id = 1.
        let _ = (crate::file_api::file_lib::INTRINSIC_PUB_ID,
                 crate::pub_sub::intrinsic_event_ids::IntrinsicEventIds::FLOW_SERVICE_CHANGE,
                 pkt);
    }

    /// ground: `const char* Flow::get_service() const` (flow.h:533 accessor) —
    /// returns the current service name string.
    pub fn get_service(&self) -> *const std::os::raw::c_char {
        // ground flow.h:533: return service;
        self.service
    }

    /// ground: `void Flow::finalize_trust(Active& active)` (flow.h:442-445) —
    /// finalizes deferred trust by delegating to DeferredTrust::finalize.
    /// DEVIATION: Rust DeferredTrust::finalize takes `*mut c_void`; ground takes
    /// `Active&`. The pointer cast is safe because Active is a plain struct.
    pub fn finalize_trust(&mut self, active: &mut crate::packet_io::active::Active) {
        // ground flow.h:444: deferred_trust.finalize(active);
        self.deferred_trust.finalize(active as *mut crate::packet_io::active::Active as *mut std::os::raw::c_void);
    }

    /// ground: `bool was_blocked() const` (flow.h:308-309)
    pub fn was_blocked(&self) -> bool {
        (self.ssn_state.session_flags & (SSNFLAG_DROP_CLIENT | SSNFLAG_DROP_SERVER)) != 0
    }

    /// ground: `void flush(bool do_cleanup = true)` (flow.h:189, flow.cc:134)
    /// DEV: `do_cleanup` leg needs DetectionEngine (blocker #10); the reset
    /// leg below is the safe subset. Documented deviation.
    pub fn flush(&mut self, _do_cleanup: bool) {
        // ground: flowstats flush + session flush + context_chain flush.
        // DEFERRED: DetectionEngine integration (blocker #10).
    }

    /// ground: `void reset(bool do_cleanup = true)` (flow.h:190, flow.cc:145)
    /// DEV: `do_cleanup` leg needs DetectionEngine (blocker #10).
    pub fn reset(&mut self, _do_cleanup: bool) {
        // ground: resets flow state, clears session, resets stats.
        // DEFERRED: DetectionEngine integration (blocker #10).
    }

}

