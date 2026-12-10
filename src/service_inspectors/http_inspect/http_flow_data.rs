//! http_flow_data — ported from service_inspectors/http_inspect/http_flow_data.h
//!
//! Ground: http_flow_data.h 236 L / 9773 B / md5 ea841074d7ec96f4e62f515b689fd418;
//! http_flow_data.cc 322 L / 10978 B / md5 76ec82d966ae44a76754f13e6947dc67
//! @ fe29cbe7403a.
//!
//! Row 901. The HTTP flow-data seat: 11 consumers; gates http_msg_section,
//! http_transaction, http_js_norm, http_query_parser, http_api, http_inspect.
//!
//! Ground class `HttpFlowData : public snort::FlowData` (h:51). Faces landed:
//!   - static inspector_id + init() (h:56-:57) — module-level AtomicU32
//!     (the house FlowData-subclass posture, cf. HttpCursorData row 899).
//!   - get_type_expected / set_hx_body_state / finish_hx_body (h:90-:97, cc:266-:288)
//!   - get_hx_stream_id / is_for_httpx (h:99-:100, cc:290-:293)
//!   - half_reset (cc:129-:178), trailer_prep (cc:180-:189), garbage_collect
//!     (cc:191-:205)
//!   - pipeline ring buffer MAX_PIPELINE=100 (h:200, cc:207-:254):
//!     add_to_pipeline / pipeline_length / take_from_pipeline / delete_pipeline
//!   - get_infractions (cc:256-:264)
//!   - the [2] client/server data arrays (h:110-:226)
//!
//! Deviations:
//!   - The C `HttpFlowData : snort::FlowData` subclass becomes a struct
//!     EMBEDDING the inspector_id + init() pattern (the FlowData base ctor /
//!     attach / detach lifecycle is not landed; the Rust seat owns the data
//!     directly).  The `FLOW_DATA_SIZE_OF_EXTRA` memory-accounting macro
//!     (h:65-:66) is left-open (no Rust FlowData size accounting).
//!   - The C ctor's `flow->stream_intf->get_stream_id` httpx detection face
//!     (cc:75-:84) is LEFT-OPEN (Flow is a stub; no stream_intf).
//!   - The C dtor's ~20 raw-pointer deletes (cc:100-:127) are dropped — the
//!     Rust seat owns its data (Vec / Option / arrays); no C new/delete.
//!   - The unlanded-class pointers (HttpCutter*, HttpCompressStream*,
//!     HttpJSNorm*, HttpQueryParser*, HttpTransaction*, MimeSession*,
//!     UtfDecodeSession*, fd_session_t*, partial_mime_bufs) ride as
//!     `Option<*mut c_void>` raw-pointer seats (the RAW-POINTER LAW: the C
//!     faces are left-open; the Rust port does not allocate or delete them).
//!   - The pipeline ring buffer stores `Option<*mut c_void>` (HttpTransaction*
//!     is unlanded); the ring arithmetic (front/back/overflow/underflow) is
//!     byte-faithful to the C (cc:207-:254).
//!   - REG_TEST faces (instance_count, seq_num, show) are left-open.
//!   - The `friend class` declaration block (h:68-:88) is dropped (Rust has no
//!     friend; the access-control face is inherent to the seat's pub faces).
//!
//! LEFT-OPEN (deps not landed):
//!   - FlowData base (attach/detach/size-accounting) — src/flow/flow.rs is a stub.
//!   - HttpCutter / HttpCompressStream / HttpJSNorm / HttpQueryParser /
//!     HttpTransaction / HttpMsgHeader / HttpMsgRequest / HttpMsgStatus /
//!     HttpMsgSection — all unlanded.
//!   - MimeSession / UtfDecodeSession / fd_session_t / File_Decomp_* faces.
//!   - HttpTestManager REG_TEST faces.

use std::os::raw::c_void;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::helpers::event_gen::EventGen;
use crate::helpers::infractions::Infractions;
use crate::service_inspectors::http_inspect::http_common::{
    HXBodyState, SectionType, SourceId, StatusCode,
};
use crate::service_inspectors::http_inspect::http_enum::{
    ChunkState, MethodId, PartialFlushType, VersionId, PegCount, HTTP_GID,
};
use crate::service_inspectors::http_inspect::http_event::{
    HttpEventGen, HttpInfractions, EVENT__MAX_VALUE, EVENT__NONE,
};
use crate::service_inspectors::http_inspect::http_module::{
    increment_peg_counts, get_peg_counts,
};

/// Module-level inspector_id counter — the C `static unsigned
/// HttpFlowData::inspector_id` (h:56, cc:48).  The house FlowData-subclass
/// posture (cf. HttpCursorData row 899 CURSOR_DATA_ID).
static FLOW_DATA_INSPECTOR_ID: AtomicU32 = AtomicU32::new(0);

/// http_flow_data.h:57 `static void init() { inspector_id =
/// snort::FlowData::create_flow_data_id(); }` — rides the house
/// create_flow_data_id provider (survivor_flow_data.rs:143).
pub fn init() {
    let id = crate::framework::survivor_flow_data::create_flow_data_id();
    FLOW_DATA_INSPECTOR_ID.store(id, Ordering::SeqCst);
}

/// http_flow_data.h:56 `static unsigned inspector_id;` — the current value.
pub fn inspector_id() -> u32 {
    FLOW_DATA_INSPECTOR_ID.load(Ordering::SeqCst)
}

/// http_flow_data.h:200 `static const int MAX_PIPELINE = 100;` — the pipeline
/// ring-buffer capacity (requests seen - responses seen <= MAX_PIPELINE).
pub const MAX_PIPELINE: usize = 100;

/// http_flow_data.h:164-:168 `struct FdCallbackContext { HttpInfractions*
/// infractions; HttpEventGen* events; }` — the fd-alert callback context.
#[derive(Debug, Clone, Default)]
pub struct FdCallbackContext {
    pub infractions: Option<*mut HttpInfractions>,
    pub events: Option<*mut HttpEventGen>,
}

/// http_flow_data.h:51 `class HttpFlowData : public snort::FlowData`.
///
/// The Rust seat owns the [2] client/server data arrays directly; the unlanded
/// class pointers ride as raw-pointer seats (the C faces are left-open).
pub struct HttpFlowData {
    // h:103 `const HttpParaList* const params;`
    pub params: Option<*const crate::service_inspectors::http_inspect::http_module::HttpParaList>,

    // *** StreamSplitter internal data - scan() (h:112-:131)
    /// h:113 `HttpCutter* cutter[2]` — LEFT-OPEN (HttpCutter unlanded).
    pub cutter: [Option<*mut c_void>; 2],
    /// h:116 `uint8_t* section_buffer[2]`
    pub section_buffer: [Option<*mut u8>; 2],
    /// h:117 `uint32_t section_offset[2]`
    pub section_offset: [u32; 2],
    /// h:118 `uint32_t chunk_expected_length[2]`
    pub chunk_expected_length: [u32; 2],
    /// h:119 `uint32_t running_total[2]`
    pub running_total: [u32; 2],
    /// h:120-:121 `HttpEnums::ChunkState chunk_state[2] = { CHUNK_NEWLINES, CHUNK_NEWLINES }`
    pub chunk_state: [ChunkState; 2],
    /// h:122 `uint32_t partial_raw_bytes[2]`
    pub partial_raw_bytes: [u32; 2],
    /// h:123 `uint8_t* partial_buffer[2]`
    pub partial_buffer: [Option<*mut u8>; 2],
    /// h:124 `uint32_t partial_buffer_length[2]`
    pub partial_buffer_length: [u32; 2],

    // *** StreamSplitter internal data - scan() => reassemble() (h:126-:131)
    /// h:127 `uint32_t num_excess[2]`
    pub num_excess: [u32; 2],
    /// h:128 `uint32_t num_good_chunks[2]`
    pub num_good_chunks: [u32; 2],
    /// h:129 `uint32_t octets_expected[2]`
    pub octets_expected: [u32; 2],
    /// h:130 `bool is_broken_chunk[2]`
    pub is_broken_chunk: [bool; 2],
    /// h:131 `uint64_t partial_flush_counter = 0`
    pub partial_flush_counter: u64,

    // *** StreamSplitter => Inspector (h:133-:140)
    /// h:134-:135 `HttpCommon::SectionType section_type[2] = { SEC__NOT_COMPUTE, SEC__NOT_COMPUTE }`
    pub section_type: [SectionType; 2],
    /// h:136 `int32_t octets_reassembled[2] = { STAT_NOT_PRESENT, STAT_NOT_PRESENT }`
    pub octets_reassembled: [i32; 2],
    /// h:137 `int32_t num_head_lines[2] = { STAT_NOT_PRESENT, STAT_NOT_PRESENT }`
    pub num_head_lines: [i32; 2],
    /// h:138 `bool tcp_close[2]`
    pub tcp_close: [bool; 2],
    /// h:139 `HttpEnums::PartialFlushType partial_flush[2] = { PF_NONE, PF_NONE }`
    pub partial_flush: [PartialFlushType; 2],
    /// h:140 `uint64_t last_connect_trans_w_early_traffic = 0`
    pub last_connect_trans_w_early_traffic: u64,

    // *** Compress / infractions / events (h:142-:144)
    /// h:142 `HttpCompressStream* compress[2]` — LEFT-OPEN (HttpCompressStream unlanded).
    pub compress: [Option<*mut c_void>; 2],
    /// h:143 `HttpInfractions* infractions[2] = { new HttpInfractions, new HttpInfractions }`
    pub infractions: [HttpInfractions; 2],
    /// h:144 `HttpEventGen* events[2] = { new HttpEventGen, new HttpEventGen }`
    pub events: [HttpEventGen; 2],

    // *** Inspector => StreamSplitter (h:153-:161)
    /// h:154 `HttpCommon::SectionType type_expected[2] = { SEC_REQUEST, SEC_STATUS }`
    pub type_expected: [SectionType; 2],
    /// h:155 `bool last_request_was_connect = false`
    pub last_request_was_connect: bool,
    /// h:156 `bool stretch_section_to_packet[2]`
    pub stretch_section_to_packet: [bool; 2],
    /// h:157 `bool accelerated_blocking[2]`
    pub accelerated_blocking: [bool; 2],
    /// h:158 `uint64_t zero_nine_expected = 0`
    pub zero_nine_expected: u64,
    /// h:160 `int64_t data_length[2] = { STAT_NOT_PRESENT, STAT_NOT_PRESENT }`
    pub data_length: [i64; 2],
    /// h:161 `uint32_t section_size_target[2]`
    pub section_size_target: [u32; 2],

    // *** Inspector's internal data about the current message (h:163-:197)
    /// h:169 `FdCallbackContext fd_alert_context[2]`
    pub fd_alert_context: [FdCallbackContext; 2],
    /// h:170 `snort::MimeSession* mime_state[2]` — LEFT-OPEN (MimeSession unlanded).
    pub mime_state: [Option<*mut c_void>; 2],
    /// h:171 `snort::UtfDecodeSession* utf_state[2]` — LEFT-OPEN (UtfDecodeSession unlanded).
    pub utf_state: [Option<*mut c_void>; 2],
    /// h:172 `fd_session_t* fd_state[2]` — LEFT-OPEN (fd_session_t unlanded).
    pub fd_state: [Option<*mut c_void>; 2],
    /// h:173-:174 `int64_t file_depth_remaining[2] = { STAT_NOT_PRESENT, STAT_NOT_PRESENT }`
    pub file_depth_remaining: [i64; 2],
    /// h:175-:176 `int64_t detect_depth_remaining[2] = { STAT_NOT_PRESENT, STAT_NOT_PRESENT }`
    pub detect_depth_remaining: [i64; 2],
    /// h:177-:178 `int32_t publish_depth_remaining[2] = { STAT_NOT_PRESENT, STAT_NOT_PRESENT }`
    pub publish_depth_remaining: [i32; 2],
    /// h:179-:180 `int32_t file_decomp_buffer_size_remaining[2] = { STAT_NOT_PRESENT, STAT_NOT_PRESENT }`
    pub file_decomp_buffer_size_remaining: [i32; 2],
    /// h:181 `uint64_t expected_trans_num[2] = { 1, 1 }`
    pub expected_trans_num: [u64; 2],
    /// h:184 `int64_t body_octets[2] = { STAT_NOT_PRESENT, STAT_NOT_PRESENT }`
    pub body_octets: [i64; 2],
    /// h:186 `int64_t file_octets[2] = { STAT_NOT_PRESENT, STAT_NOT_PRESENT }`
    pub file_octets: [i64; 2],
    /// h:187 `int32_t publish_octets[2]`
    pub publish_octets: [i32; 2],
    /// h:188 `uint32_t partial_inspected_octets[2]`
    pub partial_inspected_octets: [u32; 2],
    /// h:189 `uint8_t* partial_detect_buffer[2]`
    pub partial_detect_buffer: [Option<*mut u8>; 2],
    /// h:190 `uint32_t partial_detect_length[2]`
    pub partial_detect_length: [u32; 2],
    /// h:191 `uint32_t partial_js_detect_length[2]`
    pub partial_js_detect_length: [u32; 2],
    /// h:192 `std::list<MimeBufs>* partial_mime_bufs[2]` — LEFT-OPEN (MimeBufs unlanded).
    pub partial_mime_bufs: [Option<*mut c_void>; 2],
    /// h:193 `bool partial_mime_last_complete[2] = { true, true }`
    pub partial_mime_last_complete: [bool; 2],
    /// h:194 `int32_t status_code_num = STAT_NOT_PRESENT`
    pub status_code_num: i32,
    /// h:195-:196 `HttpEnums::VersionId version_id[2] = { VERS__NOT_PRESENT, VERS__NOT_PRESENT }`
    pub version_id: [VersionId; 2],
    /// h:197 `HttpEnums::MethodId method_id = METH__NOT_PRESENT`
    pub method_id: MethodId,

    // *** Transaction management including pipelining (h:199-:220)
    /// h:202 `HttpTransaction* transaction[2]` — LEFT-OPEN (HttpTransaction unlanded).
    pub transaction: [Option<*mut c_void>; 2],
    /// h:205 `HttpTransaction* discard_list` — LEFT-OPEN (HttpTransaction unlanded).
    pub discard_list: Option<*mut c_void>,
    /// h:207 `HttpTransaction** pipeline` — the ring buffer (HttpTransaction* unlanded;
    /// rides raw-pointer seats).
    pub pipeline: Option<Vec<Option<*mut c_void>>>,
    /// h:208 `int16_t pipeline_front`
    pub pipeline_front: i16,
    /// h:209 `int16_t pipeline_back`
    pub pipeline_back: i16,
    /// h:210 `bool pipeline_overflow`
    pub pipeline_overflow: bool,
    /// h:211 `bool pipeline_underflow`
    pub pipeline_underflow: bool,

    /// h:217-:218 `HttpJSNorm* js_ctx[2]` / `js_ctx_mime[2]` — LEFT-OPEN (HttpJSNorm unlanded).
    pub js_ctx: [Option<*mut c_void>; 2],
    pub js_ctx_mime: [Option<*mut c_void>; 2],
    /// h:219 `bool cutover_on_clear`
    pub cutover_on_clear: bool,
    /// h:220 `bool ssl_search_abandoned`
    pub ssl_search_abandoned: bool,

    // *** HTTP/X handling (h:222-:226)
    /// h:223 `bool for_httpx`
    pub for_httpx: bool,
    /// h:224 `int64_t hx_stream_id = -1`
    pub hx_stream_id: i64,
    /// h:225-:226 `HttpCommon::HXBodyState hx_body_state[2] = { HX_BODY_NOT_COMPLETE, HX_BODY_NOT_COMPLETE }`
    pub hx_body_state: [HXBodyState; 2],
}

// The raw-pointer seats are not Clone (the C faces are left-open; no C new/delete
// in the Rust port).  Manual Clone would need to deep-copy the unlanded objects,
// which is not possible without their definitions.

impl HttpFlowData {
    /// Ctor (cc:54-:85).  The C face is `HttpFlowData(Flow* flow, const
    /// HttpParaList* params_) : FlowData(inspector_id), params(params_)`.
    /// The FlowData base ctor + the `flow->stream_intf->get_stream_id` httpx
    /// detection face (cc:75-:84) are LEFT-OPEN (Flow is a stub).
    ///
    /// The peg-count increment (cc:70-:73) IS landed: the Rust seat bumps
    /// PEG_CONCURRENT_SESSIONS and tracks PEG_MAX_CONCURRENT_SESSIONS.
    pub fn new(params: Option<*const crate::service_inspectors::http_inspect::http_module::HttpParaList>) -> Self {
        // cc:70-:73: increment concurrent-session pegs.
        increment_peg_counts(PegCount::PEG_CONCURRENT_SESSIONS);
        if get_peg_counts(PegCount::PEG_MAX_CONCURRENT_SESSIONS)
            < get_peg_counts(PegCount::PEG_CONCURRENT_SESSIONS)
        {
            increment_peg_counts(PegCount::PEG_MAX_CONCURRENT_SESSIONS);
        }

        Self {
            params,
            cutter: [None, None],
            section_buffer: [None, None],
            section_offset: [0, 0],
            chunk_expected_length: [0, 0],
            running_total: [0, 0],
            chunk_state: [ChunkState::CHUNK_NEWLINES, ChunkState::CHUNK_NEWLINES],
            partial_raw_bytes: [0, 0],
            partial_buffer: [None, None],
            partial_buffer_length: [0, 0],
            num_excess: [0, 0],
            num_good_chunks: [0, 0],
            octets_expected: [0, 0],
            is_broken_chunk: [false, false],
            partial_flush_counter: 0,
            section_type: [SectionType::SEC__NOT_COMPUTE, SectionType::SEC__NOT_COMPUTE],
            octets_reassembled: [StatusCode::STAT_NOT_PRESENT as i32, StatusCode::STAT_NOT_PRESENT as i32],
            num_head_lines: [StatusCode::STAT_NOT_PRESENT as i32, StatusCode::STAT_NOT_PRESENT as i32],
            tcp_close: [false, false],
            partial_flush: [PartialFlushType::PF_NONE, PartialFlushType::PF_NONE],
            last_connect_trans_w_early_traffic: 0,
            compress: [None, None],
            infractions: [HttpInfractions::default(), HttpInfractions::default()],
            events: [HttpEventGen::default(), HttpEventGen::default()],
            type_expected: [SectionType::SEC_REQUEST, SectionType::SEC_STATUS],
            last_request_was_connect: false,
            stretch_section_to_packet: [false, false],
            accelerated_blocking: [false, false],
            zero_nine_expected: 0,
            data_length: [StatusCode::STAT_NOT_PRESENT as i64, StatusCode::STAT_NOT_PRESENT as i64],
            section_size_target: [0, 0],
            fd_alert_context: [FdCallbackContext::default(), FdCallbackContext::default()],
            mime_state: [None, None],
            utf_state: [None, None],
            fd_state: [None, None],
            file_depth_remaining: [StatusCode::STAT_NOT_PRESENT as i64, StatusCode::STAT_NOT_PRESENT as i64],
            detect_depth_remaining: [StatusCode::STAT_NOT_PRESENT as i64, StatusCode::STAT_NOT_PRESENT as i64],
            publish_depth_remaining: [StatusCode::STAT_NOT_PRESENT as i32, StatusCode::STAT_NOT_PRESENT as i32],
            file_decomp_buffer_size_remaining: [StatusCode::STAT_NOT_PRESENT as i32, StatusCode::STAT_NOT_PRESENT as i32],
            expected_trans_num: [1, 1],
            body_octets: [StatusCode::STAT_NOT_PRESENT as i64, StatusCode::STAT_NOT_PRESENT as i64],
            file_octets: [StatusCode::STAT_NOT_PRESENT as i64, StatusCode::STAT_NOT_PRESENT as i64],
            publish_octets: [0, 0],
            partial_inspected_octets: [0, 0],
            partial_detect_buffer: [None, None],
            partial_detect_length: [0, 0],
            partial_js_detect_length: [0, 0],
            partial_mime_bufs: [None, None],
            partial_mime_last_complete: [true, true],
            status_code_num: StatusCode::STAT_NOT_PRESENT as i32,
            version_id: [VersionId::VERS__NOT_PRESENT, VersionId::VERS__NOT_PRESENT],
            method_id: MethodId::METH__NOT_PRESENT,
            transaction: [None, None],
            discard_list: None,
            pipeline: None,
            pipeline_front: 0,
            pipeline_back: 0,
            pipeline_overflow: false,
            pipeline_underflow: false,
            js_ctx: [None, None],
            js_ctx_mime: [None, None],
            cutover_on_clear: false,
            ssl_search_abandoned: false,
            for_httpx: false,
            hx_stream_id: -1,
            hx_body_state: [HXBodyState::HX_BODY_NOT_COMPLETE, HXBodyState::HX_BODY_NOT_COMPLETE],
        }
    }

    /// http_flow_data.h:90-:91 `get_type_expected(SourceId source_id) const`.
    pub fn get_type_expected(&self, source_id: SourceId) -> SectionType {
        self.type_expected[source_id as usize]
    }

    /// http_flow_data.h:96-:97 `set_hx_body_state(SourceId, HXBodyState)`.
    pub fn set_hx_body_state(&mut self, source_id: SourceId, state: HXBodyState) {
        self.hx_body_state[source_id as usize] = state;
    }

    /// http_flow_data.h:99, cc:290-:293 `get_hx_stream_id() const`.
    pub fn get_hx_stream_id(&self) -> i64 {
        self.hx_stream_id
    }

    /// http_flow_data.h:100 `is_for_httpx() const`.
    pub fn is_for_httpx(&self) -> bool {
        self.for_httpx
    }

    /// cc:129-:178 `half_reset(SourceId source_id)`.  Resets the per-half
    /// state.  The C face deletes compress/mime_state/utf_state/fd_state and
    /// news a fresh HttpInfractions; the Rust seat resets the owned data
    /// directly (the raw-pointer deletes are left-open).
    pub fn half_reset(&mut self, source_id: SourceId) {
        let src = source_id as usize;
        // cc:135-:137
        self.version_id[src] = VersionId::VERS__NOT_PRESENT;
        self.data_length[src] = StatusCode::STAT_NOT_PRESENT as i64;
        self.body_octets[src] = StatusCode::STAT_NOT_PRESENT as i64;
        self.file_octets[src] = StatusCode::STAT_NOT_PRESENT as i64;
        // cc:140-:143
        self.partial_inspected_octets[src] = 0;
        self.section_size_target[src] = 0;
        self.stretch_section_to_packet[src] = false;
        self.accelerated_blocking[src] = false;
        // cc:144-:146
        self.file_depth_remaining[src] = StatusCode::STAT_NOT_PRESENT as i64;
        self.detect_depth_remaining[src] = StatusCode::STAT_NOT_PRESENT as i64;
        self.publish_depth_remaining[src] = StatusCode::STAT_NOT_PRESENT as i32;
        // cc:148-:158: the C deletes compress/mime_state/utf_state/fd_state;
        // the Rust raw-pointer seats are left-open (no C delete).
        // cc:159-:160: the C deletes + news infractions; the Rust seat resets.
        self.infractions[src] = HttpInfractions::default();
        // cc:161-:163
        self.section_offset[src] = 0;
        self.chunk_state[src] = ChunkState::CHUNK_NEWLINES;
        self.chunk_expected_length[src] = 0;

        if source_id == SourceId::SRC_CLIENT {
            // cc:166-:169
            self.type_expected[SourceId::SRC_CLIENT as usize] = SectionType::SEC_REQUEST;
            self.expected_trans_num[SourceId::SRC_CLIENT as usize] += 1;
            self.method_id = MethodId::METH__NOT_PRESENT;
        } else {
            // cc:172-:176
            self.type_expected[SourceId::SRC_SERVER as usize] = SectionType::SEC_STATUS;
            // cc:174-:175: the C checks transaction[SRC_SERVER]->final_response();
            // LEFT-OPEN (HttpTransaction unlanded).
            self.status_code_num = StatusCode::STAT_NOT_PRESENT as i32;
        }
    }

    /// cc:180-:189 `trailer_prep(SourceId source_id)`.
    pub fn trailer_prep(&mut self, source_id: SourceId) {
        let src = source_id as usize;
        self.type_expected[src] = SectionType::SEC_TRAILER;
        // cc:183-:188: the C deletes compress/mime_state/utf_state;
        // the Rust raw-pointer seats are left-open (no C delete).
    }

    /// cc:191-:205 `garbage_collect()`.  Walks the discard_list, deleting
    /// cleared transactions.  LEFT-OPEN (HttpTransaction unlanded); the Rust
    /// seat walks the raw-pointer list but cannot call is_clear()/delete.
    pub fn garbage_collect(&mut self) {
        // The C face is a linked-list walk over discard_list calling
        // is_clear() + delete.  HttpTransaction is unlanded, so the Rust
        // seat cannot replicate the walk.  Left-open.
    }

    /// cc:256-:264 `get_infractions(SourceId source_id)`.  Returns the
    /// flow-level infractions if present, else the transaction's.
    /// The C face asserts transaction[source_id] != nullptr when
    /// infractions[source_id] == nullptr; the Rust seat returns the
    /// flow-level infractions (the transaction face is LEFT-OPEN).
    pub fn get_infractions(&mut self, source_id: SourceId) -> &mut HttpInfractions {
        // The C face: if infractions[source_id] != nullptr, return it; else
        // return transaction[source_id]->get_infractions(source_id).
        // The Rust seat always has the flow-level infractions (owned), so it
        // returns those.  The transaction fallback is LEFT-OPEN.
        &mut self.infractions[source_id as usize]
    }

    /// cc:266-:288 `finish_hx_body(SourceId, HXBodyState, bool
    /// clear_partial_buffer)`.
    pub fn finish_hx_body(
        &mut self,
        source_id: SourceId,
        state: HXBodyState,
        clear_partial_buffer: bool,
    ) {
        let src = source_id as usize;
        // cc:269-:270: assert(hx_body_state == NOT_COMPLETE || == LAST_SEG);
        assert!(
            self.hx_body_state[src] == HXBodyState::HX_BODY_NOT_COMPLETE
                || self.hx_body_state[src] == HXBodyState::HX_BODY_LAST_SEG,
            "finish_hx_body: invalid prior hx_body_state"
        );
        self.hx_body_state[src] = state;
        self.partial_flush[src] = PartialFlushType::PF_NONE;
        if clear_partial_buffer {
            // cc:276-:287
            self.partial_buffer_length[src] = 0;
            self.partial_buffer[src] = None;
            self.partial_detect_length[src] = 0;
            self.partial_detect_buffer[src] = None;
            self.body_octets[src] += self.partial_inspected_octets[src] as i64;
            self.partial_inspected_octets[src] = 0;
        }
    }

    // *** Pipeline ring buffer (cc:207-:254) ***

    /// cc:207-:225 `add_to_pipeline(HttpTransaction* latest)`.  The C face
    /// news the ring on first insert + increments PEG_PIPELINED_FLOWS; then
    /// the ring arithmetic.  The Rust seat rides `Option<Vec<...>>` for the
    /// ring (the C `HttpTransaction**` raw face is left-open).
    pub fn add_to_pipeline(&mut self, latest: Option<*mut c_void>) -> bool {
        if self.pipeline.is_none() {
            // cc:209-:213
            self.pipeline = Some(Vec::with_capacity(MAX_PIPELINE));
            for _ in 0..MAX_PIPELINE {
                self.pipeline.as_mut().unwrap().push(None);
            }
            increment_peg_counts(PegCount::PEG_PIPELINED_FLOWS);
        }
        // cc:214: assert(!pipeline_overflow && !pipeline_underflow);
        assert!(!self.pipeline_overflow && !self.pipeline_underflow);
        let new_back = ((self.pipeline_back as usize + 1) % MAX_PIPELINE) as i16;
        if new_back as usize == self.pipeline_front as usize {
            // cc:216-:220
            self.pipeline_overflow = true;
            return false;
        }
        self.pipeline.as_mut().unwrap()[self.pipeline_back as usize] = latest;
        self.pipeline_back = new_back;
        increment_peg_counts(PegCount::PEG_PIPELINED_REQUESTS);
        true
    }

    /// cc:227-:233 `pipeline_length()`.
    pub fn pipeline_length(&self) -> i32 {
        let mut size = self.pipeline_back as i32 - self.pipeline_front as i32;
        if size < 0 {
            size += MAX_PIPELINE as i32;
        }
        size
    }

    /// cc:235-:245 `take_from_pipeline()`.
    pub fn take_from_pipeline(&mut self) -> Option<*mut c_void> {
        // cc:237: assert(!pipeline_underflow);
        assert!(!self.pipeline_underflow);
        if self.pipeline_back == self.pipeline_front {
            return None;
        }
        let old_front = self.pipeline_front;
        self.pipeline_front = ((self.pipeline_front as usize + 1) % MAX_PIPELINE) as i16;
        self.pipeline.as_ref().unwrap()[old_front as usize]
    }

    /// cc:247-:254 `delete_pipeline()`.  The C face deletes each transaction
    /// in the ring + the ring array.  The Rust raw-pointer seats are
    /// left-open (no C delete); the ring is reset to None.
    pub fn delete_pipeline(&mut self) {
        // The C face deletes each pipeline[k] + delete[] pipeline.
        // The Rust raw-pointer seats are left-open (HttpTransaction unlanded).
        self.pipeline = None;
        self.pipeline_front = 0;
        self.pipeline_back = 0;
    }
}