#![allow(dead_code)]
//! Tier 1 item 2 — production `FpPacketView` implementor wrapping the real
//! `Packet` (the D1 fold: the C resolves every leg through `p->` and
//! `p->context->` raw seats; the view rides the same raw seats so it is
//! `'static` and droppable into `Rc<RefCell<dyn FpPacketView>>`).
//!
//! Ground cites (read-only /opt/data/snort3-src):
//!   - is_from_application_client/server — packet.cc:330-344
//!   - is_detection_enabled — packet.cc:240-248 (landed packet.rs:669)
//!   - get_detect_limit — packet.h:264-265 (landed packet.rs:488)
//!   - is_cooked — packet.h:218-219 (landed packet.rs:469)
//!   - get_snort_protocol_id — packet.cc:253-259 (landed packet.rs:698)
//!   - flow_inspector_present — fp_detect.cc:858 `p->flow ? p->flow->gadget : nullptr`
//!   - flow_direction_aborted — fp_detect.cc:1194 + Flow::is_direction_aborted (flow.rs:1513)
//!   - suppress_flow_event — fp_detect.cc:240-245 writer ladder + flow.h:570-572 bitfaces
//!   - active_action_ge_drop — active.h:135 `active_action >= ACT_DROP`
//!   - packet_would_be_dropped — active.h:137-138 `active_status == AST_WOULD`
//!   - can_partial_block_session — active.cc:714-715
//!   - icmp_type — fp_detect.cc:1080 `p->ptrs.icmph->type`
//!   - sp/dp — fp_detect.cc:1095/1112 `p->ptrs.sp` / `p->ptrs.dp`
//!   - pkt_type — decode-data.h:45-48 PktType enum (field, not method)
//!   - ip_api — ip.h src/dst/type (landed IpApiLite subset, rtn-checks.rs:44)
//!   - num_layers — packet.h:142 `uint8_t num_layers`
//!   - pkth_ts — packet.h:144 era `pkth->ts` + DAQ_PktHdr_t ts_sec/ts_usec
//!   - context_num — ips_context.h `context_num` field
//!
//! Deviations (never-landed seats, cited):
//!   - alt_buffer/file_data — IpsContext carries NO alt_data/file_data DataPointer
//!     (the DetectionEngine context wrapper owns alt_data; the view returns empty)
//!   - has_ips_cont/ips_cont_reloaded — Flow::ips_cont NEVER landed (row fold)
//!   - can_partial_block_session — needs ActiveWorld s_suspend_reason (caller-owned,
//!     not threaded through the view); returns false
//!   - rebase_outer_ip/rebase_inner_ip — set_outer_ip_api landed (layer.rs:102) but
//!     IpApi lacks pay_len()/ip_data(); the rebase walks layers only
//!   - enter_outer_udp/exit_outer_udp — layers unpopulated (decoder not wired); returns None

use crate::detection::detection_options::{DotPacketEvalView, DotTimeVal};
use crate::detection::fp_detect::{FpPacketView, FpUdpOuterSave, PayloadSeat};
use crate::detection::ips_context::IpsContext;
use crate::detection::rtn_checks::{IpApiLite, PacketLite, IAT_4, IAT_6, IAT_DATA, IAT_NONE};
use crate::framework::pdu_section::PduSection as FwdPduSection;
use crate::packet_io::active::AST_WOULD;
use crate::protocols::ip_api::{IpApi, IpApiType};
use crate::protocols::packet::Packet;

/// ground: active.h:65 `{ ACT_TRUST, ACT_ALLOW, ACT_HOLD, ACT_RETRY,
/// ACT_REWRITE, ACT_DROP, ACT_BLOCK, ACT_RESET, ACT_MAX }` — ACT_DROP
/// is the 6th element (0-indexed = 5).
const ACT_DROP: u8 = 5;

/// Convert packet.rs's own PduSection to the framework's PduSection
/// (the trait's sect() face). The two enums share ordinals 0-4 but
/// differ on Error (packet.rs=6, framework=5).
fn convert_sect(s: crate::protocols::packet::PduSection) -> FwdPduSection {
    use crate::protocols::packet::PduSection as PkSect;
    match s {
        PkSect::None => FwdPduSection::PsNone,
        PkSect::Header => FwdPduSection::PsHeader,
        PkSect::HeaderBody => FwdPduSection::PsHeaderBody,
        PkSect::Body => FwdPduSection::PsBody,
        PkSect::Trailer => FwdPduSection::PsTrailer,
        PkSect::Error => FwdPduSection::PsError,
    }
}

/// Production implementor of `FpPacketView` (the D1 fold).
///
/// The view rides raw `*mut Packet` / `*mut IpsContext` seats so it is
/// `'static` and droppable into `Rc<RefCell<dyn FpPacketView>>`. The
/// caller owns the underlying Packet and IpsContext and guarantees they
/// outlive the view.
pub struct FpPacketViewImpl {
    /// ground: `Packet* p` (the raw seat the C fp_detect.cc reads/writes).
    pkt: *mut Packet,
    /// ground: `IpsContext* context` (the raw seat for context-side legs).
    context: *mut IpsContext,
    /// matched buffers pushed via push_matched_buffer (the C
    /// context->matched_buffers vector; the view owns the copy).
    matched_buffers: Vec<(String, Vec<u8>, usize)>,
}

impl FpPacketViewImpl {
    /// Create a view over a Packet and optional IpsContext.
    ///
    /// # Safety
    /// The caller guarantees `pkt` and `context` are live, non-null
    /// pointers that outlive the view. `context` may be null (the C
    /// context seat is optional for some legs).
    pub unsafe fn new(pkt: *mut Packet, context: *mut IpsContext) -> Self {
        Self {
            pkt,
            context,
            matched_buffers: Vec::new(),
        }
    }

    /// Create a view from a mutable reference (safe wrapper).
    pub fn from_mut(pkt: &mut Packet) -> Self {
        Self {
            pkt,
            context: std::ptr::null_mut(),
            matched_buffers: Vec::new(),
        }
    }

    /// SAFETY: caller guarantees pkt is non-null.
    unsafe fn pkt_ref(&self) -> &Packet {
        debug_assert!(!self.pkt.is_null());
        unsafe { &*self.pkt }
    }

    /// SAFETY: caller guarantees pkt is non-null.
    unsafe fn pkt_mut(&mut self) -> &mut Packet {
        debug_assert!(!self.pkt.is_null());
        unsafe { &mut *self.pkt }
    }

    /// Convert the Packet's IpApi to the lite seat the trait requires.
    /// Ground: ip.h:122-125 (src/dst/type fields).
    fn ip_api_lite(&self) -> IpApiLite {
        let api = unsafe { &self.pkt_ref().ptrs.ip_api };
        let iat = match api.type_ {
            IpApiType::None => IAT_NONE,
            IpApiType::Ipv4 => IAT_4,
            IpApiType::Ipv6 => IAT_6,
            IpApiType::Data => IAT_DATA,
        };
        IpApiLite {
            iat,
            src: api.src,
            dst: api.dst,
        }
    }
}

impl DotPacketEvalView for FpPacketViewImpl {
    /// ground: packet.h:144 era `ts = p.pkth->ts` — the DAQ_PktHdr_t
    /// ts_sec/ts_usec legs.
    fn pkth_ts(&self) -> DotTimeVal {
        let pkt = unsafe { self.pkt_ref() };
        if pkt.pkth.is_null() {
            return DotTimeVal::default();
        }
        // SAFETY: pkth checked non-null above.
        let hdr = unsafe { &*pkt.pkth };
        DotTimeVal {
            tv_sec: hdr.ts_sec,
            tv_usec: hdr.ts_usec,
        }
    }

    /// ground: ips_context.h `context_num` field.
    fn context_num(&self) -> u64 {
        if self.context.is_null() {
            return 0;
        }
        // SAFETY: context checked non-null above.
        unsafe { (*self.context).context_num }
    }

    /// ground: packet.h:136 `uint64_t packet_flags` widened to u32.
    fn packet_flags(&self) -> u32 {
        unsafe { self.pkt_ref().packet_flags as u32 }
    }

    /// ground: the :797/:854/:860/:873 set/or legs.
    fn set_packet_flags(&mut self, flags: u32) {
        unsafe { self.pkt_mut().packet_flags = flags as u64 };
    }

    /// ground: decode_data.h:44 region proto_bits.
    fn proto_bits(&self) -> u32 {
        unsafe { self.pkt_ref().proto_bits }
    }

    /// ground: packet.h:228 `assert(ptrs.udph)`.
    fn ptrs_udph_nonnull(&self) -> bool {
        !unsafe { self.pkt_ref().ptrs.udph.is_null() }
    }

    /// ground: cc :411 `!eval_data.p->flow`.
    fn has_flow(&self) -> bool {
        !unsafe { self.pkt_ref().flow.is_null() }
    }

    /// ground: packet.cc:253-259 (landed packet.rs:698).
    fn get_snort_protocol_id(&mut self) -> crate::target_based::snort_protocols::SnortProtocolId {
        unsafe { self.pkt_ref().get_snort_protocol_id() }
    }

    /// ground: cc :400 `p->context->otnx` — the OtnxMatchData seat.
    /// DEVIATION: IpsContext carries no otnx field; returns 0.
    fn context_otnx_seat(&self) -> u64 {
        0
    }

    /// ground: the :355 head-chain ride arg — the landed rtn_checks
    /// chain's PacketLite twin mirror. P2k: moved from the FpPacketView
    /// impl block to the DotPacketEvalView impl block (the seat rides the
    /// DotPacketEvalView dyn); the body is unchanged.
    fn pkt_lite_mirror(&self) -> PacketLite {
        PacketLite {
            proto_bits: unsafe { self.pkt_ref().proto_bits },
            sp: unsafe { self.pkt_ref().ptrs.sp },
            dp: unsafe { self.pkt_ref().ptrs.dp },
            ip_api: self.ip_api_lite(),
        }
    }

    /// ground: cc :633 `p->context->matched_buffers.emplace_back(...)`.
    /// DEVIATION: the view owns the copy (the context vector is unlanded).
    fn push_matched_buffer(&mut self, name: &str, bytes: &[u8], size: usize) {
        self.matched_buffers
            .push((name.to_string(), bytes.to_vec(), size));
    }

    /// ground: the :791-:792 `if ( !p->pkth ) p->pkth = new DAQ_PktHdr_t()` face.
    /// DEVIATION: the view does not own the pkth allocation; no-op.
    fn ensure_pkth(&mut self) {}

    /// P2m: the Content-node evaluate provider's byte-accessor. The
    /// base trait (DotPacketEvalView) DEFAULTS this to the empty slice;
    /// the production view OVERRIDES it to the payload-windowed bytes —
    /// the SAME slice `content_search_slice` hands the route-(b) matcher
    /// (detection_engine.cc:206-207 `p->data = c->buf`, payload-relative
    /// base), so a `depth:N`/`offset:N` content constraint measures from
    /// the L4 payload base exactly as ground does. Whole-datagram bytes
    /// would mis-base the depth clamp (the sqlmap literal sits past the
    /// transport header).
    fn payload_bytes(&self) -> &[u8] {
        crate::detection::matcher::content_search_slice(unsafe { self.pkt_ref() })
    }
}

impl FpPacketView for FpPacketViewImpl {
    /// ground: decode-data.h:45-48 PktType enum — the FIELD (not method).
    fn pkt_type(&self) -> u8 {
        (unsafe { self.pkt_ref().ptrs.pkt_type }) as u8
    }

    /// ground: packet.h:147 `PduSection sect` — converted to the
    /// framework's PduSection (the trait's face).
    fn sect(&self) -> FwdPduSection {
        convert_sect(unsafe { self.pkt_ref().sect })
    }

    /// ground: packet.cc:338-344.
    fn is_from_application_server(&self) -> bool {
        let pkt = unsafe { self.pkt_ref() };
        if pkt.flow.is_null() {
            return pkt.is_from_server();
        }
        // SAFETY: flow checked non-null above.
        let swapped = unsafe { (*pkt.flow).flags.app_direction_swapped };
        if swapped {
            pkt.is_from_client()
        } else {
            pkt.is_from_server()
        }
    }

    /// ground: packet.cc:330-336.
    fn is_from_application_client(&self) -> bool {
        let pkt = unsafe { self.pkt_ref() };
        if pkt.flow.is_null() {
            return pkt.is_from_client();
        }
        // SAFETY: flow checked non-null above.
        let swapped = unsafe { (*pkt.flow).flags.app_direction_swapped };
        if swapped {
            pkt.is_from_server()
        } else {
            pkt.is_from_client()
        }
    }

    /// ground: packet.cc:240-248 (landed packet.rs:669).
    fn detection_enabled(&self, to_server: bool) -> bool {
        unsafe { self.pkt_ref().is_detection_enabled(to_server) }
    }

    /// ground: fp_detect.cc:858 `p->flow ? p->flow->gadget : nullptr`.
    fn flow_inspector_present(&self) -> bool {
        let pkt = unsafe { self.pkt_ref() };
        if pkt.flow.is_null() {
            return false;
        }
        // SAFETY: flow checked non-null above.
        let gadget = unsafe { (*pkt.flow).gadget };
        !gadget.is_null()
    }

    /// ground: fp_detect.cc:1194 + Flow::is_direction_aborted (flow.rs:1513).
    fn flow_direction_aborted(&self, from_client: bool) -> bool {
        let pkt = unsafe { self.pkt_ref() };
        if pkt.flow.is_null() {
            return false;
        }
        // SAFETY: flow checked non-null above.
        let flow = unsafe { &*pkt.flow };
        flow.is_direction_aborted(from_client)
    }

    /// ground: fp_detect.cc:240-245 writer ladder + flow.h:570-572.
    /// kind 0 = pblock (:241), 1 = wblock (:243), 2 = block (:245).
    fn suppress_flow_event(&mut self, kind: u8) {
        let pkt = unsafe { self.pkt_mut() };
        if pkt.flow.is_null() {
            return;
        }
        // SAFETY: flow checked non-null above.
        let flow = unsafe { &mut *pkt.flow };
        match kind {
            0 => flow.flags.ips_pblock_event_suppressed = true,
            1 => flow.flags.ips_wblock_event_suppressed = true,
            _ => flow.flags.ips_block_event_suppressed = true,
        }
    }

    /// ground: fp_detect.cc:1080 `p->ptrs.icmph->type`.
    fn icmp_type(&self) -> u8 {
        let pkt = unsafe { self.pkt_ref() };
        if pkt.ptrs.icmph.is_null() {
            return 0;
        }
        // SAFETY: icmph checked non-null above.
        unsafe { (*pkt.ptrs.icmph).type_ }
    }

    /// ground: fp_detect.cc:1095 `p->ptrs.sp`.
    fn sp(&self) -> u16 {
        unsafe { self.pkt_ref().ptrs.sp }
    }

    /// ground: fp_detect.cc:1112 `p->ptrs.dp`.
    fn dp(&self) -> u16 {
        unsafe { self.pkt_ref().ptrs.dp }
    }

    /// ground: fp_detect.cc:884-892 `p->data` (the raw packet bytes).
    fn data(&self) -> &[u8] {
        &unsafe { self.pkt_ref() }.data
    }

    /// ground: packet.h:264-265 (landed packet.rs:488).
    fn detect_limit(&self) -> u16 {
        unsafe { self.pkt_ref().get_detect_limit() }
    }

    /// ground: packet.h:218 (landed packet.rs:469).
    fn is_cooked(&self) -> bool {
        unsafe { self.pkt_ref().is_cooked() }
    }

    /// ground: fp_detect.cc:446-447 / :937-938 / :977-978 / :1149-1150.
    /// The payload seat: opaque (token, len) pair. The view re-solves
    /// the bytes; addresses NEVER FAKED at the payload seat (D12).
    fn payload_seat(&self) -> PayloadSeat {
        PayloadSeat {
            token: 0,
            len: unsafe { self.pkt_ref().dsize } as u32,
        }
    }

    /// ground: the restore legs (:468-:469 / :966-:967 / :1032-:1033).
    /// DEVIATION: the payload mutation seat is not yet wired; no-op.
    fn set_payload(&mut self, _seat: PayloadSeat) {}

    /// ground: layer.h:208-:209 `set_outer_ip_api` + the C caller legs
    /// `p->data = p->ptrs.ip_api.ip_data(); p->dsize = p->ptrs.ip_api.pay_len()`.
    /// DEVIATION: IpApi lacks pay_len()/ip_data(); walks layers only.
    fn rebase_outer_ip(&mut self, curr_layer: &mut i8) -> bool {
        let pkt = unsafe { self.pkt_mut() };
        let mut api = IpApi::default();
        // SAFETY: layers pointer is raw; set_outer_ip_api null-guards internally.
        unsafe { pkt.set_outer_ip_api(&mut api, curr_layer) }
    }

    /// ground: layer.h:196-:197 `set_inner_ip_api` + the :455-:456 legs.
    /// DEVIATION: the ip_data()/pay_len() data/dsize legs are not yet wired
    /// (IpApi lacks pay_len()/ip_data()); this walks layers only, mirroring
    /// rebase_outer_ip. The decoder (not yet ported) populates p->layers; this
    /// walks them faithfully once populated.
    fn rebase_inner_ip(&mut self, curr_layer: &mut i8) -> bool {
        let pkt = unsafe { self.pkt_mut() };
        let mut api = IpApi::default();
        // SAFETY: layers pointer is raw; set_inner_ip_api null-guards internally.
        unsafe { pkt.set_inner_ip_api(&mut api, curr_layer) }
    }

    /// ground: ip.h:122-125 (src/dst/type fields).
    fn ip_api(&self) -> IpApiLite {
        self.ip_api_lite()
    }

    /// ground: fp_detect.cc:1152-:1167 the fpEvalPacketUdp outer-udp swap.
    /// DEVIATION: layers unpopulated (decoder not wired); returns None.
    fn enter_outer_udp(&mut self) -> Option<FpUdpOuterSave> {
        None
    }

    /// ground: fp_detect.cc:1180-:1184 the restore ladder.
    /// DEVIATION: no-op (enter_outer_udp returns None).
    fn exit_outer_udp(&mut self, _save: FpUdpOuterSave) {}

    /// ground: packet.h:166 `uint16_t dsize`.
    fn dsize(&self) -> u16 {
        unsafe { self.pkt_ref().dsize }
    }

    /// ground: active.h:135 `active_action >= ACT_DROP`.
    fn active_action_ge_drop(&self) -> bool {
        let pkt = unsafe { self.pkt_ref() };
        if pkt.active.is_null() {
            return false;
        }
        // SAFETY: active checked non-null above.
        let active = unsafe { &*pkt.active };
        active.active_action >= ACT_DROP
    }

    /// ground: active.cc:714-715.
    /// DEVIATION: needs ActiveWorld s_suspend_reason (caller-owned, not
    /// threaded through the view); returns false.
    fn can_partial_block_session(&self) -> bool {
        false
    }

    /// ground: active.h:137-138 `active_status == AST_WOULD`.
    fn packet_would_be_dropped(&self) -> bool {
        let pkt = unsafe { self.pkt_ref() };
        if pkt.active.is_null() {
            return false;
        }
        // SAFETY: active checked non-null above.
        let active = unsafe { &*pkt.active };
        active.active_status == AST_WOULD
    }

    /// ground: fp_detect.cc:1284-:1293 the detection-continuation wall.
    /// DEVIATION: Flow::ips_cont NEVER landed; returns false.
    fn has_ips_cont(&self) -> bool {
        false
    }

    /// ground: fp_detect.cc:1284-:1293 is-reloaded gate.
    /// DEVIATION: Flow::ips_cont NEVER landed; returns false.
    fn ips_cont_reloaded(&self) -> bool {
        false
    }

    /// ground: fp_detect.cc:1287 `eval(*p)` — the wall body.
    /// DEVIATION: default empty (the wall is never-owned).
    fn ips_cont_eval_note(&self) {}

    /// ground: fp_detect.cc:1290-:1291 `delete; = nullptr` fold.
    /// DEVIATION: default empty (the wall is never-owned).
    fn ips_cont_drop(&mut self) {}

    /// ground: ips_context.h:162 `DataBuffer alt_data` behind
    /// DetectionEngine::get-alt-buffer.
    /// DEVIATION: IpsContext carries no alt_data field (the
    /// DetectionEngine context wrapper owns it); returns empty.
    fn alt_buffer(&self) -> &[u8] {
        &[]
    }

    /// ground: ips_context.h:158 `DataPointer file_data`.
    /// DEVIATION: IpsContext carries no file_data DataPointer; returns empty.
    fn file_data(&self) -> &[u8] {
        &[]
    }

    /// ground: packet.h:142 `uint8_t num_layers` widened to i8.
    fn num_layers(&self) -> i8 {
        (unsafe { self.pkt_ref().num_layers }) as i8
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::decode_data::PktType;
    use crate::packet_io::active::Active;
    use crate::protocols::packet::{Packet, PKT_DETECT_LIMIT, PKT_FROM_CLIENT, PKT_FROM_SERVER};

    #[test]
    fn test_basic_fields() {
        let mut pkt = Packet::new(vec![0u8; 100], 1);
        pkt.dsize = 50;
        pkt.proto_bits = 0x0F;
        pkt.num_layers = 3;

        let view = FpPacketViewImpl::from_mut(&mut pkt);

        assert_eq!(view.dsize(), 50);
        assert_eq!(view.proto_bits(), 0x0F);
        assert_eq!(view.num_layers(), 3);
        assert_eq!(view.data().len(), 100);
        assert!(!view.has_flow());
        assert!(!view.is_cooked());
    }

    #[test]
    fn test_ip_api_lite() {
        let mut pkt = Packet::new(vec![0u8; 100], 1);
        pkt.ptrs.ip_api.type_ = IpApiType::Ipv4;

        let view = FpPacketViewImpl::from_mut(&mut pkt);
        let lite = view.ip_api();
        assert_eq!(lite.iat, IAT_4);
    }

    #[test]
    fn test_detect_limit() {
        let mut pkt = Packet::new(vec![0u8; 100], 1);
        pkt.dsize = 80;
        pkt.alt_dsize = 60;
        pkt.packet_flags |= PKT_DETECT_LIMIT;

        let view = FpPacketViewImpl::from_mut(&mut pkt);
        assert_eq!(view.detect_limit(), 60);
    }

    #[test]
    fn test_pkt_type_field() {
        let mut pkt = Packet::new(vec![0u8; 100], 1);
        pkt.ptrs.pkt_type = PktType::Tcp;

        let view = FpPacketViewImpl::from_mut(&mut pkt);
        assert_eq!(view.pkt_type(), 2); // Tcp = 2
    }

    #[test]
    fn test_sect_conversion() {
        let mut pkt = Packet::new(vec![0u8; 100], 1);
        pkt.sect = crate::protocols::packet::PduSection::Body;

        let view = FpPacketViewImpl::from_mut(&mut pkt);
        assert_eq!(view.sect(), FwdPduSection::PsBody);
    }

    #[test]
    fn test_packet_flags_roundtrip() {
        let mut pkt = Packet::new(vec![0u8; 100], 1);
        let mut view = FpPacketViewImpl::from_mut(&mut pkt);

        view.set_packet_flags(PKT_FROM_CLIENT as u32);
        assert_eq!(view.packet_flags(), PKT_FROM_CLIENT as u32);
        assert!(view.is_from_client()); // derived default
    }

    #[test]
    fn test_from_client_server() {
        let mut pkt = Packet::new(vec![0u8; 100], 1);
        pkt.packet_flags = PKT_FROM_CLIENT;

        let view = FpPacketViewImpl::from_mut(&mut pkt);
        assert!(view.is_from_client()); // derived default on the trait
        // No flow -> application_client falls back to is_from_client
        assert!(view.is_from_application_client());
        assert!(!view.is_from_application_server());
    }

    #[test]
    fn test_active_drops() {
        let mut pkt = Packet::new(vec![0u8; 100], 1);
        let mut active = Active::new();
        active.active_status = AST_WOULD;
        active.active_action = ACT_DROP;
        pkt.active = &mut active;

        let view = FpPacketViewImpl::from_mut(&mut pkt);
        assert!(view.packet_would_be_dropped());
        assert!(view.active_action_ge_drop());
    }

    #[test]
    fn test_context_num() {
        let mut pkt = Packet::new(vec![0u8; 100], 1);
        let mut ctx = IpsContext::default();
        ctx.context_num = 42;

        let view = unsafe { FpPacketViewImpl::new(&mut pkt, &mut ctx) };
        assert_eq!(view.context_num(), 42);
    }

    #[test]
    fn test_pkth_ts() {
        let mut pkt = Packet::new(vec![0u8; 100], 1);
        // pkth is null by default -> DotTimeVal::default()
        let view = FpPacketViewImpl::from_mut(&mut pkt);
        let ts = view.pkth_ts();
        assert_eq!(ts.tv_sec, 0);
        assert_eq!(ts.tv_usec, 0);
    }

    #[test]
    fn test_push_matched_buffer() {
        let mut pkt = Packet::new(vec![0u8; 100], 1);
        let mut view = FpPacketViewImpl::from_mut(&mut pkt);

        view.push_matched_buffer("test", &[1, 2, 3], 3);
        assert_eq!(view.matched_buffers.len(), 1);
        assert_eq!(view.matched_buffers[0].0, "test");
    }

    #[test]
    fn test_pkt_lite_mirror() {
        let mut pkt = Packet::new(vec![0u8; 100], 1);
        pkt.proto_bits = 0x0F;
        pkt.ptrs.sp = 80;
        pkt.ptrs.dp = 443;
        pkt.ptrs.ip_api.type_ = IpApiType::Ipv4;

        let view = FpPacketViewImpl::from_mut(&mut pkt);
        let mirror = view.pkt_lite_mirror();
        assert_eq!(mirror.proto_bits, 0x0F);
        assert_eq!(mirror.sp, 80);
        assert_eq!(mirror.dp, 443);
        assert_eq!(mirror.ip_api.iat, IAT_4);
    }
}