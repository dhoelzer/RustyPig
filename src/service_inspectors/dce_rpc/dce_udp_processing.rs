// dce_udp_processing - ported from service_inspectors/dce_rpc/dce_udp_processing.cc (687 L)
// Original: 687 lines, md5: dff84eed40290aeebbb173a69a7a2bf4 @ fe29cbe7403a
// (no companion .h in ground)
//
// Deviations (documented):
// - ground DceRpcClHdr lives in dce_udp.h:70 (unported); defined here locally with ground's
//   exact field layout (62 bytes) and inline accessors from dce_udp.h:105-176
// - ground uses DCE2_List (splayed/sorted) with compare/free callbacks for activity and
//   fragment trackers; Rust uses Vec-based trackers keyed on Uuid (dce_list.rs has no
//   callback registration)
// - ground DetectionEngine::get_current_packet() thread-local packet access; Rust takes the
//   packet + session data as explicit parameters
// - ground dce_alert(); Rust records the alert code in ClProcessOutcome::alert (the detection
//   engine queue_event API is unported)
// - ground DCE2_GetRpkt() reassembly packet creation; Rust builds the reassembly buffer and
//   returns it in ClProcessOutcome::reassembled (packet mock infra unported)
// - ground session->update_direction(); Rust returns it in ClProcessOutcome::update_direction
// - ground DCE2_Detect(sd); Rust sets ClProcessOutcome::detect_called (detection deferred)
// - ground DCE2_ResetRopts; Rust carries a DceRopts struct (ground dce_common.h:174-196)
// - ground IP_MAXPACKET; Rust uses 65535
// - ground ground CATCH_TEST_BUILD unit tests; none exist in this file

use super::dce_utils::{
    dce_rpc_byte_order, dce_rpc_ntohs, dce_rpc_ntohl, dce_rpc_htons, dce_rpc_htonl,
    dce2_copy_uuid, Uuid, DceRpcBoFlag, DCE2_SENTINEL,
};
use super::dce_common::Dce2Policy;
use super::dce_udp_module::{
    DCE2_CL_BAD_MAJOR_VERSION, DCE2_CL_BAD_PDU_TYPE, DCE2_CL_DATA_LT_HDR,
    DCE2_CL_EXCESSIVE_ACTIVITY_TRACKERS, DCE2_CL_EXCESSIVE_FRAGMENTS,
    DCE2_CL_DEFAULT_MAX_ACTIVITY_TRACKERS, DCE2_CL_DEFAULT_MAX_FRAG_TRACKER_NODES,
};
use super::dce_http_server_module::GID_DCE2;

// Max sequence number (ground dce_udp_processing.cc:46)
pub const DCE2_CL__MAX_SEQ_NUM: u32 = u32::MAX;

// IP_MAXPACKET (ground dce_udp_processing.cc:373)
pub const IP_MAXPACKET: usize = 65535;

// CL header length = sizeof(DceRpcClHdr) (ground dce_udp.h:32)
pub const DCE2_MOCK_HDR_LEN__CL: usize = 62;

// Protocol version (ground dce_common.h:150)
pub const DCERPC_PROTO_MAJOR_VERS__4: u8 = 4;

/// PDU type (ground dce_common.h:120-147: enum DceRpcPduType)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DceRpcPduType {
    Request = 0,
    Ping = 1,
    Response = 2,
    Fault = 3,
    Working = 4,
    NoCall = 5,
    Reject = 6,
    Ack = 7,
    ClCancel = 8,
    Fack = 9,
    CancelAck = 10,
    Bind = 11,
    BindAck = 12,
    BindNack = 13,
    AlterContext = 14,
    AlterContextResp = 15,
    Auth3 = 16,
    Shutdown = 17,
    CoCancel = 18,
    Orphaned = 19,
    MicrosoftProprietaryOutlook2003RpcOverHttp = 20,
    Max = 21,
}

/// CL flags1 bits (ground dce_udp.h:95-103: enum DceRpcClFlags1)
pub const DCERPC_CL_FLAGS1__RESERVED_01: u8 = 0x01;
pub const DCERPC_CL_FLAGS1__LASTFRAG: u8 = 0x02;
pub const DCERPC_CL_FLAGS1__FRAG: u8 = 0x04;
pub const DCERPC_CL_FLAGS1__NOFACK: u8 = 0x08;
pub const DCERPC_CL_FLAGS1__MAYBE: u8 = 0x10;
pub const DCERPC_CL_FLAGS1__IDEMPOTENT: u8 = 0x20;
pub const DCERPC_CL_FLAGS1__BROADCAST: u8 = 0x40;
pub const DCERPC_CL_FLAGS1__RESERVED_80: u8 = 0x80;

/// Connectionless header (ground dce_udp.h:70-93: struct DceRpcClHdr)
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct DceRpcClHdr {
    pub rpc_vers: u8,
    pub ptype: u8,
    pub flags1: u8,
    pub flags2: u8,
    pub drep: [u8; 3],
    pub serial_hi: u8,
    pub object: Uuid,
    pub if_id: Uuid,
    pub act_id: Uuid,
    pub server_boot: u32,
    pub if_vers: u32,
    pub seqnum: u32,
    pub opnum: u16,
    pub ihint: u16,
    pub ahint: u16,
    pub len: u16,
    pub fragnum: u16,
    pub auth_proto: u8,
    pub serial_lo: u8,
}

// Inline accessors (ground dce_udp.h:105-176)

/// ground dce_udp.h:105-108: DceRpcClRpcVers
pub fn dce_rpc_cl_rpc_vers(cl: &DceRpcClHdr) -> u8 {
    cl.rpc_vers
}

/// ground dce_udp.h:110-113: DceRpcClPduType
pub fn dce_rpc_cl_pdu_type(cl: &DceRpcClHdr) -> u8 {
    cl.ptype
}

/// ground dce_udp.h:115-118: DceRpcClByteOrder
pub fn dce_rpc_cl_byte_order(cl: &DceRpcClHdr) -> DceRpcBoFlag {
    dce_rpc_byte_order(cl.drep[0])
}

/// ground dce_udp.h:120-123: DceRpcClLen
pub fn dce_rpc_cl_len(cl: &DceRpcClHdr) -> u16 {
    dce_rpc_ntohs(cl.len, dce_rpc_cl_byte_order(cl))
}

/// ground dce_udp.h:125-128: DceRpcClOpnum
pub fn dce_rpc_cl_opnum(cl: &DceRpcClHdr) -> u16 {
    dce_rpc_ntohs(cl.opnum, dce_rpc_cl_byte_order(cl))
}

/// ground dce_udp.h:130-133: DceRpcClSeqNum
pub fn dce_rpc_cl_seq_num(cl: &DceRpcClHdr) -> u32 {
    dce_rpc_ntohl(cl.seqnum, dce_rpc_cl_byte_order(cl))
}

/// ground dce_udp.h:135-138: DceRpcClIface
pub fn dce_rpc_cl_iface(cl: &DceRpcClHdr) -> &Uuid {
    &cl.if_id
}

/// ground dce_udp.h:140-143: DceRpcClIfaceVers
pub fn dce_rpc_cl_iface_vers(cl: &DceRpcClHdr) -> u32 {
    dce_rpc_ntohl(cl.if_vers, dce_rpc_cl_byte_order(cl))
}

/// ground dce_udp.h:145-148: DceRpcClFragNum
pub fn dce_rpc_cl_frag_num(cl: &DceRpcClHdr) -> u16 {
    dce_rpc_ntohs(cl.fragnum, dce_rpc_cl_byte_order(cl))
}

/// ground dce_udp.h:150-153: DceRpcClFragFlag
pub fn dce_rpc_cl_frag_flag(cl: &DceRpcClHdr) -> u8 {
    cl.flags1 & DCERPC_CL_FLAGS1__FRAG
}

/// ground dce_udp.h:155-158: DceRpcClFirstFrag
pub fn dce_rpc_cl_first_frag(cl: &DceRpcClHdr) -> bool {
    dce_rpc_cl_frag_flag(cl) != 0 && dce_rpc_cl_frag_num(cl) == 0
}

/// ground dce_udp.h:160-163: DceRpcClLastFrag
pub fn dce_rpc_cl_last_frag(cl: &DceRpcClHdr) -> u8 {
    cl.flags1 & DCERPC_CL_FLAGS1__LASTFRAG
}

/// ground dce_udp.h:165-176: DceRpcClFrag
pub fn dce_rpc_cl_frag(cl: &DceRpcClHdr) -> bool {
    if dce_rpc_cl_frag_flag(cl) != 0 {
        if dce_rpc_cl_last_frag(cl) != 0 && dce_rpc_cl_frag_num(cl) == 0 {
            return false;
        }
        return true;
    }
    false
}

/// Fragment node (ground dce_udp_processing.cc:50-54: struct DCE2_ClFragNode)
#[derive(Debug, Clone)]
pub struct ClFragNode {
    pub frag_number: u32,
    pub frag_len: u16,
    pub frag_data: Vec<u8>,
}

/// Fragment tracker (ground dce_udp_processing.cc:56-66: struct DCE2_ClFragTracker)
#[derive(Debug, Clone)]
pub struct ClFragTracker {
    pub iface: Uuid,
    pub iface_vers: u32,
    pub opnum: i32,
    pub data_byte_order: i32,
    pub frags: Vec<ClFragNode>,
    pub num_expected_frags: i32,
}

impl ClFragTracker {
    fn new() -> Self {
        Self {
            iface: Uuid { time_low: 0, time_mid: 0, time_high_and_version: 0, clock_seq_and_reserved: 0, clock_seq_low: 0, node: [0; 6] },
            iface_vers: 0,
            opnum: DCE2_SENTINEL,
            data_byte_order: DCE2_SENTINEL,
            frags: Vec::new(),
            num_expected_frags: DCE2_SENTINEL,
        }
    }
}

/// Activity tracker (ground dce_udp_processing.cc:68-75: struct DCE2_ClActTracker)
#[derive(Debug, Clone)]
pub struct ClActTracker {
    pub act: Uuid,
    pub seq_num: u32,
    pub seq_num_invalid: u8,
    pub frag_tracker: ClFragTracker,
}

impl ClActTracker {
    fn new() -> Self {
        Self {
            act: Uuid { time_low: 0, time_mid: 0, time_high_and_version: 0, clock_seq_and_reserved: 0, clock_seq_low: 0, node: [0; 6] },
            seq_num: 0,
            seq_num_invalid: 0,
            frag_tracker: ClFragTracker::new(),
        }
    }
}

/// CL tracker (ground dce_udp.h:178-181: struct DCE2_ClTracker)
#[derive(Debug, Clone, Default)]
pub struct ClTracker {
    pub act_trackers: Vec<ClActTracker>,
}

/// Rule options (ground dce_common.h:174-196: struct DCE2_Roptions)
#[derive(Debug, Clone)]
pub struct DceRopts {
    pub first_frag: i32,
    pub iface: Uuid,
    pub iface_vers: u32,
    pub opnum: i32,
    pub stub_data: Vec<u8>,
}

/// UDP stats (ground dce_udp.h:34-66: struct dce2UdpStats; PegCount -> u64)
#[derive(Debug, Clone, Default)]
pub struct Dce2UdpStats {
    pub events: u64,
    pub udp_sessions: u64,
    pub udp_pkts: u64,
    pub cl_request: u64,
    pub cl_ack: u64,
    pub cl_cancel: u64,
    pub cl_cli_fack: u64,
    pub cl_ping: u64,
    pub cl_response: u64,
    pub cl_reject: u64,
    pub cl_cancel_ack: u64,
    pub cl_srv_fack: u64,
    pub cl_fault: u64,
    pub cl_nocall: u64,
    pub cl_working: u64,
    pub cl_other_req: u64,
    pub cl_other_resp: u64,
    pub cl_fragments: u64,
    pub cl_max_frag_size: u64,
    pub cl_frag_reassembled: u64,
    pub cl_max_seqnum: u64,
    pub concurrent_sessions: u64,
    pub max_concurrent_sessions: u64,
}

/// Outcome of one connectionless processing call (carries what the ground would have pushed
/// into the detection engine / session / reassembly packet)
#[derive(Debug, Clone, Default)]
pub struct ClProcessOutcome {
    /// alert code if dce_alert() fired (ground dce_udp_processing.cc:126,236,254,323)
    pub alert: Option<u16>,
    /// gid for the alert (GID_DCE2 = 133, ground dce_common.h:44)
    pub gid: u32,
    /// true if DCE2_Detect(sd) was called (ground lines 288, 437, 505)
    pub detect_called: bool,
    /// reassembled CL-frag buffer, if any (ground DCE2_ClFragReassemble)
    pub reassembled: Option<Vec<u8>>,
    /// requested session direction update (ground line 173)
    pub update_direction: Option<bool>,
}

/// Connectionless processing context (ground DCE2_SsnData + config, simplified)
pub struct ClProcessContext<'a> {
    /// max activity trackers (ground dce_udp.h:46-49: dce2UdpProtoConf.max_activity_trackers)
    pub max_activity_trackers: u32,
    /// max frag tracker nodes (ground dce_udp_module.h:62-65)
    pub max_frag_tracker_nodes: u32,
    /// disable defrag (ground dce_common.h:108: dce2CommonProtoConf.disable_defrag)
    pub disable_defrag: bool,
    /// max frag len (ground dce_common.h:109: dce2CommonProtoConf.max_frag_len)
    pub max_frag_len: i32,
    /// policy (ground dce_common.h:114: dce2CoProtoConf.policy)
    pub policy: Dce2Policy,
    /// stats (ground dce_udp.h:67: dce2_udp_stats)
    pub stats: &'a mut Dce2UdpStats,
}

/// Header checks (ground dce_udp_processing.cc:228-247: DCE2_ClHdrChecks)
fn cl_hdr_checks(_stats: &mut Dce2UdpStats, cl_hdr: &DceRpcClHdr) -> Result<(), u16> {
    if dce_rpc_cl_rpc_vers(cl_hdr) != DCERPC_PROTO_MAJOR_VERS__4 {
        return Err(DCE2_CL_BAD_MAJOR_VERSION);
    }

    if dce_rpc_cl_pdu_type(cl_hdr) >= DceRpcPduType::Max as u8 {
        return Err(DCE2_CL_BAD_PDU_TYPE);
    }

    Ok(())
}

/// Get or insert activity tracker (ground dce_udp_processing.cc:250-283: DCE2_ClGetActTracker)
fn cl_get_act_tracker<'a>(
    clt: &'a mut ClTracker,
    cl_hdr: &DceRpcClHdr,
    max_activity_trackers: u32,
) -> Result<&'a mut ClActTracker, u16> {
    let uuid = {
        let mut u = Uuid { time_low: 0, time_mid: 0, time_high_and_version: 0, clock_seq_and_reserved: 0, clock_seq_low: 0, node: [0; 6] };
        dce2_copy_uuid(&mut u, &cl_hdr.act_id, dce_rpc_cl_byte_order(cl_hdr));
        u
    };

    // Try to find a currently active activity tracker (ground line 259-263)
    if let Some(idx) = clt.act_trackers.iter().position(|at| dce2_uuid_eq(&at.act, &uuid)) {
        return Ok(&mut clt.act_trackers[idx]);
    }

    // Didn't find one: check the limit (ground line 273-279)
    if (clt.act_trackers.len() as u32) >= max_activity_trackers {
        return Err(DCE2_CL_EXCESSIVE_ACTIVITY_TRACKERS);
    }

    // Insert a new activity tracker (ground line 282)
    clt.act_trackers.push(ClActTracker::new());
    let at = clt.act_trackers.last_mut().unwrap();
    dce2_copy_uuid(&mut at.act, &cl_hdr.act_id, dce_rpc_cl_byte_order(cl_hdr));
    Ok(at)
}

/// UUID equality helper (ground uses DCE2_UuidCompare with the splay tree)
fn dce2_uuid_eq(a: &Uuid, b: &Uuid) -> bool {
    a.time_low == b.time_low
        && a.time_mid == b.time_mid
        && a.time_high_and_version == b.time_high_and_version
        && a.clock_seq_and_reserved == b.clock_seq_and_reserved
        && a.clock_seq_low == b.clock_seq_low
        && a.node == b.node
}

/// Handle a full CL request (ground dce_udp_processing.cc:285-341: DCE2_ClRequest)
fn cl_request(
    ctx: &mut ClProcessContext,
    at: &mut ClActTracker,
    cl_hdr: &DceRpcClHdr,
    _data_ptr: &[u8],
    outcome: &mut ClProcessOutcome,
) {
    let seq_num = dce_rpc_cl_seq_num(cl_hdr);

    if seq_num > at.seq_num {
        // ground line 291-299: normal case, increment sequence number
        at.seq_num = seq_num;
        at.seq_num_invalid = 0;
        cl_reset_frag_tracker(&mut at.frag_tracker);
    } else if seq_num < at.seq_num || at.seq_num_invalid != 0 {
        // ground line 301-303: stale request, drop
        return;
    }

    // ground line 305: DCE2_ResetRopts(sd, nullptr)

    if !dce_rpc_cl_frag(cl_hdr) {
        // ground lines 307-327: full request
        if !at.frag_tracker.frags.is_empty() {
            cl_reset_frag_tracker(&mut at.frag_tracker);
        } else if seq_num != DCE2_CL__MAX_SEQ_NUM {
            at.seq_num_invalid = 1;
        } else {
            ctx.stats.cl_max_seqnum += 1;
        }
    } else {
        // ground lines 329-337: fragment
        ctx.stats.cl_fragments += 1;
        if gc_dce_defrag(ctx.disable_defrag) {
            cl_handle_frag(ctx, at, cl_hdr, _data_ptr, outcome);
            return;
        }
    }

    // ground lines 340-353: cache rule option values
    outcome.detect_called = true;
}

/// GC defrag enabled (ground dce_common.h:248-251: DCE2_GcDceDefrag)
fn gc_dce_defrag(disable_defrag: bool) -> bool {
    !disable_defrag
}

/// GC max frag set (ground dce_common.h:253-258: DCE2_GcMaxFrag)
fn gc_max_frag(max_frag_len: i32) -> bool {
    max_frag_len != DCE2_SENTINEL
}

/// GC max frag len (ground dce_common.h:260-265: DCE2_GcMaxFragLen)
fn gc_max_frag_len(max_frag_len: i32) -> u16 {
    if gc_max_frag(max_frag_len) {
        max_frag_len as u16
    } else {
        u16::MAX
    }
}

/// Handle a CL fragment (ground dce_udp_processing.cc:355-439: DCE2_ClHandleFrag)
fn cl_handle_frag(
    ctx: &mut ClProcessContext,
    at: &mut ClActTracker,
    cl_hdr: &DceRpcClHdr,
    data_ptr: &[u8],
    outcome: &mut ClProcessOutcome,
) {
    let ft = &mut at.frag_tracker;

    // ground lines 366-370: frag_len = min(cl_len, data_len)
    let frag_len = std::cmp::min(dce_rpc_cl_len(cl_hdr) as usize, data_ptr.len()) as u16;

    if frag_len == 0 {
        return;
    }

    // ground lines 375-376: track max frag size
    if frag_len as u64 > ctx.stats.cl_max_frag_size {
        ctx.stats.cl_max_frag_size = frag_len as u64;
    }

    // ground lines 378-380: cap at max frag len
    let frag_len = if gc_max_frag(ctx.max_frag_len) && (frag_len as u32) > gc_max_frag_len(ctx.max_frag_len) as u32 {
        gc_max_frag_len(ctx.max_frag_len)
    } else {
        frag_len
    };

    // ground lines 389-394: no-dups check on fragment number
    let frag_num = dce_rpc_cl_frag_num(cl_hdr);
    if ft.frags.iter().any(|fn_node| fn_node.frag_number == frag_num as u32) {
        return;
    }

    // ground lines 396-401: frag tracker node limit
    if (ft.frags.len() as u32) >= ctx.max_frag_tracker_nodes {
        outcome.alert = Some(DCE2_CL_EXCESSIVE_FRAGMENTS);
        outcome.gid = GID_DCE2;
        return;
    }

    // ground lines 404-410: create and insert frag node
    ft.frags.push(ClFragNode {
        frag_number: frag_num as u32,
        frag_len,
        frag_data: data_ptr[..frag_len as usize].to_vec(),
    });

    // ground lines 412-417: first frag sets interface uuid
    if ft.frags.len() == 1 {
        dce2_copy_uuid(&mut ft.iface, dce_rpc_cl_iface(cl_hdr), dce_rpc_cl_byte_order(cl_hdr));
        ft.iface_vers = dce_rpc_cl_iface_vers(cl_hdr);
    }

    // ground lines 419-428: last/first frag bookkeeping
    if dce_rpc_cl_last_frag(cl_hdr) != 0 {
        ft.num_expected_frags = frag_num as i32 + 1;
    } else if dce_rpc_cl_first_frag(cl_hdr) {
        ft.opnum = dce_rpc_cl_opnum(cl_hdr) as i32;
        ft.data_byte_order = dce_rpc_cl_byte_order(cl_hdr) as i32;
    }

    // sort by fragment number (ground list is DCE2_LIST_TYPE__SORTED)
    ft.frags.sort_by_key(|n| n.frag_number);

    // ground lines 431-438: all frags received?
    if ft.num_expected_frags != DCE2_SENTINEL
        && (ft.frags.len() as u16) == (ft.num_expected_frags as u16)
    {
        cl_frag_reassemble(ctx, at, cl_hdr, outcome);
        at.seq_num_invalid = 1;
        return;
    }

    // ground lines 441-455: cache rule option values
    outcome.detect_called = true;
}

/// Reassemble fragments (ground dce_udp_processing.cc:460-512: DCE2_ClFragReassemble)
fn cl_frag_reassemble(
    ctx: &mut ClProcessContext,
    at: &mut ClActTracker,
    cl_hdr: &DceRpcClHdr,
    outcome: &mut ClProcessOutcome,
) {
    let ft = &at.frag_tracker;
    let mut rbuf = vec![0u8; IP_MAXPACKET];
    let mut stub_len = 0u32;

    for fnode in ft.frags.iter() {
        if fnode.frag_len as u32 > rbuf.len() as u32 - stub_len {
            break;
        }
        rbuf[stub_len as usize..stub_len as usize + fnode.frag_len as usize]
            .copy_from_slice(&fnode.frag_data[..fnode.frag_len as usize]);
        stub_len += fnode.frag_len as u32;
    }

    // ground lines 480-483: DCE2_GetRpkt + DCE2_ClSetRdata
    // (mock packet infra unported; the buffer is returned via outcome)
    let stub_data = rbuf[..stub_len as usize].to_vec();

    // ground lines 485-505: cache rule option values
    outcome.detect_called = true;
    ctx.stats.cl_frag_reassembled += 1;
    outcome.reassembled = Some(stub_data);
}

/// Reset frag tracker (ground dce_udp_processing.cc:514-529: DCE2_ClResetFragTracker)
fn cl_reset_frag_tracker(ft: &mut ClFragTracker) {
    ft.frags.clear();
    ft.opnum = DCE2_SENTINEL;
    ft.data_byte_order = DCE2_SENTINEL;
    ft.num_expected_frags = DCE2_SENTINEL;
}

/// Main entry point (ground dce_udp_processing.cc:110-226: DCE2_ClProcess)
pub fn dce2_cl_process(
    ctx: &mut ClProcessContext,
    clt: &mut ClTracker,
    is_from_client: bool,
    data: &[u8],
) -> ClProcessOutcome {
    let mut outcome = ClProcessOutcome::default();
    outcome.gid = GID_DCE2;

    // ground lines 118-123: data length check
    if (data.len()) < DCE2_MOCK_HDR_LEN__CL {
        outcome.alert = Some(DCE2_CL_DATA_LT_HDR);
        return outcome;
    }

    // ground line 125: cl_hdr = (DceRpcClHdr*)data_ptr
    let cl_hdr: &DceRpcClHdr = unsafe { &*(data.as_ptr() as *const DceRpcClHdr) };

    // ground line 127: dce2_move(data_ptr, data_len, sizeof(DceRpcClHdr))
    // ground lines 129-130: header checks
    if let Err(code) = cl_hdr_checks(ctx.stats, cl_hdr) {
        outcome.alert = Some(code);
        return outcome;
    }

    // ground lines 132-135: get activity tracker
    let at_idx = match find_or_insert_tracker(clt, cl_hdr, ctx.max_activity_trackers) {
        Ok(idx) => idx,
        Err(code) => {
            outcome.alert = Some(code);
            return outcome;
        }
    };

    if is_from_client {
        // ground lines 137-196: client direction
        match dce_rpc_cl_pdu_type(cl_hdr) {
                    0 => {
                        // DCERPC_PDU_TYPE__REQUEST (ground line 140)
                        ctx.stats.cl_request += 1;
                        cl_request(ctx, &mut clt.act_trackers[at_idx], cl_hdr, &data[DCE2_MOCK_HDR_LEN__CL..], &mut outcome);
                    }
                    7 => {
                        // DCERPC_PDU_TYPE__ACK (ground line 147)
                        ctx.stats.cl_ack += 1;
                    }
                    8 => {
                        // DCERPC_PDU_TYPE__CL_CANCEL (ground line 151)
                        ctx.stats.cl_cancel += 1;
                    }
                    9 => {
                        // DCERPC_PDU_TYPE__FACK (ground line 155)
                        ctx.stats.cl_cli_fack += 1;
                    }
                    1 => {
                        // DCERPC_PDU_TYPE__PING (ground line 159)
                        ctx.stats.cl_ping += 1;
                    }
                    2 => {
                        // DCERPC_PDU_TYPE__RESPONSE (ground line 163-174)
                        // ground: debug_log + update_direction(SSN_DIR_FROM_SERVER)
                        outcome.update_direction = Some(true);
                    }
                    _ => {
                        // ground line 177: default
                        ctx.stats.cl_other_req += 1;
                    }
        }
    } else {
        // ground lines 198-225: server direction
        match dce_rpc_cl_pdu_type(cl_hdr) {
            2 => {
                // DCERPC_PDU_TYPE__RESPONSE (ground line 200)
                ctx.stats.cl_response += 1;
            }
            6 => {
                // DCERPC_PDU_TYPE__REJECT (ground line 203-211)
                ctx.stats.cl_reject += 1;
                let at = &mut clt.act_trackers[at_idx];
                if dce_rpc_cl_seq_num(cl_hdr) == at.seq_num {
                    cl_reset_frag_tracker(&mut at.frag_tracker);
                    at.seq_num_invalid = 1;
                }
            }
            10 => {
                // DCERPC_PDU_TYPE__CANCEL_ACK (ground line 214)
                ctx.stats.cl_cancel_ack += 1;
            }
            9 => {
                // DCERPC_PDU_TYPE__FACK (ground line 218)
                ctx.stats.cl_srv_fack += 1;
            }
            3 => {
                // DCERPC_PDU_TYPE__FAULT (ground line 222)
                ctx.stats.cl_fault += 1;
            }
            5 => {
                // DCERPC_PDU_TYPE__NOCALL (ground line 226)
                ctx.stats.cl_nocall += 1;
            }
            4 => {
                // DCERPC_PDU_TYPE__WORKING (ground line 230)
                ctx.stats.cl_working += 1;
            }
            _ => {
                // ground line 234: default
                ctx.stats.cl_other_resp += 1;
            }
        }
    }

    outcome
}

/// Find or insert an activity tracker, returning its index (ground DCE2_ClGetActTracker)
fn find_or_insert_tracker(
    clt: &mut ClTracker,
    cl_hdr: &DceRpcClHdr,
    max_activity_trackers: u32,
) -> Result<usize, u16> {
    let uuid = {
        let mut u = Uuid { time_low: 0, time_mid: 0, time_high_and_version: 0, clock_seq_and_reserved: 0, clock_seq_low: 0, node: [0; 6] };
        dce2_copy_uuid(&mut u, &cl_hdr.act_id, dce_rpc_cl_byte_order(cl_hdr));
        u
    };

    if let Some(idx) = clt.act_trackers.iter().position(|at| dce2_uuid_eq(&at.act, &uuid)) {
        return Ok(idx);
    }

    if (clt.act_trackers.len() as u32) >= max_activity_trackers {
        return Err(DCE2_CL_EXCESSIVE_ACTIVITY_TRACKERS);
    }

    clt.act_trackers.push(ClActTracker::new());
    let at = clt.act_trackers.last_mut().unwrap();
    dce2_copy_uuid(&mut at.act, &cl_hdr.act_id, dce_rpc_cl_byte_order(cl_hdr));
    Ok(clt.act_trackers.len() - 1)
}
