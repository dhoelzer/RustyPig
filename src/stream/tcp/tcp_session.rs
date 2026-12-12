// tcp_session - ported from stream/tcp/tcp_session.h (186 L)
// Original: 186 lines, md5: b6b6b8c774e751cfe1969a46d5b14cee @ fe29cbe7403a
//
// TcpSession - session for TCP stream processing.
//
// Deviations (documented):
// - ground uses Session base class; the Rust port uses a struct.
// - ground uses TcpStreamTracker client/server members; the Rust port
//   uses the same names.
// - ground uses TcpStateMachine/TcpStreamConfig/TcpEventLogger members;
//   those are deferred (not needed by Stream integration).
// - ground uses TcpSegmentDescriptor parameters in some methods; those
//   are deferred.

use crate::stream::tcp::tcp_stream_tracker::TcpStreamTracker;

/// SSN_DIR_NONE - ground: stream/stream.h:56
pub const SSN_DIR_NONE: u8 = 0x00;

/// SSN_DIR_FROM_CLIENT - ground: stream/stream.h:57
pub const SSN_DIR_FROM_CLIENT: u8 = 0x01;

/// SSN_DIR_FROM_SERVER - ground: stream/stream.h:58
pub const SSN_DIR_FROM_SERVER: u8 = 0x02;

/// SSN_DIR_BOTH - ground: stream/stream.h:59
pub const SSN_DIR_BOTH: u8 = 0x03;

/// TcpSession - ground: stream/tcp/tcp_session.h:44-183 (class TcpSession)
///
/// TCP session state: two TcpStreamTracker instances (client/server),
/// plus TCP-specific fields (no_ack, held_packet_dir, ecn, etc.).
pub struct TcpSession {
    /// ground: TcpStreamTracker client (tcp_session.h:135)
    pub client: TcpStreamTracker,

    /// ground: TcpStreamTracker server (tcp_session.h:136)
    pub server: TcpStreamTracker,

    /// ground: bool no_ack = false (tcp_session.h:134, private)
    /// Rust: made pub for Stream integration (Stream::set_no_ack_mode)
    pub no_ack: bool,

    /// ground: uint8_t held_packet_dir = SSN_DIR_NONE (tcp_session.h:150)
    /// Rust: made pub for Stream integration (Stream::get_held_pkt_seq)
    pub held_packet_dir: u8,

    /// ground: uint8_t ecn = 0 (tcp_session.h:151)
    pub ecn: u8,

    /// ground: bool tcp_init = false (tcp_session.h:139)
    pub tcp_init: bool,

    /// ground: uint32_t pkt_action_mask = ACTION_NOTHING (tcp_session.h:140)
    pub pkt_action_mask: u32,

    /// ground: uint32_t initiator_watermark = 0 (tcp_session.h:141)
    pub initiator_watermark: u32,

    /// ground: bool cleaning = false (tcp_session.h:148)
    pub cleaning: bool,

    /// ground: bool proxy_cutover_ooo_drop = false (tcp_session.h:149)
    pub proxy_cutover_ooo_drop: bool,

    /// ground: bool splitter_init = false (tcp_session.h:133, private)
    pub splitter_init: bool,

    /// ground: int32_t ingress_index = DAQ_PKTHDR_UNKNOWN (tcp_session.h:142)
    /// Rust: made pub for the #18b setup leg (reset to 0 at cc:127)
    pub ingress_index: i32,

    /// ground: int32_t egress_index = DAQ_PKTHDR_UNKNOWN (tcp_session.h:143)
    pub egress_index: i32,

    /// ground: int16_t ingress_group = DAQ_PKTHDR_UNKNOWN (tcp_session.h:144)
    pub ingress_group: i16,

    /// ground: int16_t egress_group = DAQ_PKTHDR_UNKNOWN (tcp_session.h:145)
    pub egress_group: i16,

    /// ground: uint32_t daq_flags = 0 (tcp_session.h:146)
    pub daq_flags: u32,

    /// ground: uint32_t address_space_id = 0 (tcp_session.h:147)
    pub address_space_id: u32,

    /// ground: TcpStreamConfig* tcp_config = nullptr (tcp_session.h:137)
    /// Rust: made pub for the #18b setup leg (cc:131 get_tcp_cfg). The
    /// ground get_tcp_cfg face is absent in Rust (see the setup DEVIATIONS),
    /// so setup() reads the session's own default-config seat instead.
    pub tcp_config: Option<Box<crate::stream::tcp::tcp_stream_config::TcpStreamConfig>>,
}

impl TcpSession {
    /// ground: TcpSession(snort::Flow*) : Session(f), client(true), server(false) { ... }
    /// (tcp_session.cc:89-96)
    pub fn new() -> Self {
        Self {
            // ground: client(true), server(false)
            client: TcpStreamTracker::new(true),
            server: TcpStreamTracker::new(false),
            // ground: no_ack = false
            no_ack: false,
            // ground: held_packet_dir = SSN_DIR_NONE
            held_packet_dir: 0, // SSN_DIR_NONE
            // ground: ecn = 0
            ecn: 0,
            // ground: tcp_init = false
            tcp_init: false,
            // ground: pkt_action_mask = ACTION_NOTHING
            pkt_action_mask: 0, // ACTION_NOTHING
            // ground: initiator_watermark = 0
            initiator_watermark: 0,
            // ground: cleaning = false
            cleaning: false,
            // ground: proxy_cutover_ooo_drop = false
            proxy_cutover_ooo_drop: false,
            // ground: splitter_init = false
            splitter_init: false,
            // ground: ingress_index = DAQ_PKTHDR_UNKNOWN (tcp_session.h:142)
            ingress_index: 0,
            // ground: egress_index = DAQ_PKTHDR_UNKNOWN (tcp_session.h:143)
            egress_index: 0,
            // ground: ingress_group = DAQ_PKTHDR_UNKNOWN (tcp_session.h:144)
            ingress_group: 0,
            // ground: egress_group = DAQ_PKTHDR_UNKNOWN (tcp_session.h:145)
            egress_group: 0,
            // ground: daq_flags = 0 (tcp_session.h:146)
            daq_flags: 0,
            // ground: address_space_id = 0 (tcp_session.h:147)
            address_space_id: 0,
            // ground: tcp_config = nullptr (tcp_session.h:137)
            tcp_config: None,
        }
    }

    /// ground: uint16_t TcpSession::get_mss(bool to_server) const
    /// { const TcpStreamTracker& trk = (to_server) ? client : server;
    ///   return trk.get_mss(); }
    /// (tcp_session.cc:1543-1548)
    pub fn get_mss(&self, to_server: bool) -> u16 {
        // ground: const TcpStreamTracker& trk = (to_server) ? client : server;
        let trk = if to_server { &self.client } else { &self.server };
        // ground: return trk.get_mss();
        trk.get_mss()
    }

    /// ground: uint8_t TcpSession::get_tcp_options_len(bool to_server) const
    /// { const TcpStreamTracker& trk = (to_server) ? client : server;
    ///   return trk.get_tcp_options_len(); }
    /// (tcp_session.cc:1550-1555)
    pub fn get_tcp_options_len(&self, to_server: bool) -> u8 {
        // ground: const TcpStreamTracker& trk = (to_server) ? client : server;
        let trk = if to_server { &self.client } else { &self.server };
        // ground: return trk.get_tcp_options_len();
        trk.get_tcp_options_len()
    }

    /// ground: bool TcpSession::can_set_no_ack()
    /// { return ( server.get_flush_policy() == STREAM_FLPOLICY_ON_DATA and
    ///            client.get_flush_policy() == STREAM_FLPOLICY_ON_DATA ); }
    /// (tcp_session.cc:1316-1320)
    pub fn can_set_no_ack(&self) -> bool {
        // ground: server.get_flush_policy() == STREAM_FLPOLICY_ON_DATA and
        //         client.get_flush_policy() == STREAM_FLPOLICY_ON_DATA
        self.server.get_flush_policy() == crate::stream::tcp::tcp_stream_tracker::FlushPolicy::OnData
            && self.client.get_flush_policy() == crate::stream::tcp::tcp_stream_tracker::FlushPolicy::OnData
    }

    /// ground: bool TcpSession::set_no_ack(bool b)
    /// { if ( can_set_no_ack() ) { no_ack = b; return true; } else return false; }
    /// (tcp_session.cc:1322-1331)
    pub fn set_no_ack(&mut self, b: bool) -> bool {
        // ground: if ( can_set_no_ack() )
        if self.can_set_no_ack() {
            // ground: no_ack = b; return true;
            self.no_ack = b;
            true
        } else {
            // ground: return false;
            false
        }
    }

    /// ground: bool TcpSession::is_sequenced(uint8_t dir) const
    /// (tcp_session.cc:1339-1356)
    pub fn is_sequenced(&self, dir: u8) -> bool {
        // ground: if ( dir & SSN_DIR_FROM_CLIENT )
        if dir & 0x01 != 0 {
            // SSN_DIR_FROM_CLIENT
            // ground: if ( server.get_tf_flags() & ( TF_MISSING_PREV_PKT | TF_PKT_MISSED ) )
            //            return false;
            if self.server.get_tf_flags() & (0x0080 | 0x0020) != 0 {
                return false;
            }
        }

        // ground: if ( dir & SSN_DIR_FROM_SERVER )
        if dir & 0x02 != 0 {
            // SSN_DIR_FROM_SERVER
            // ground: if ( client.get_tf_flags() & ( TF_MISSING_PREV_PKT | TF_PKT_MISSED ) )
            //            return false;
            if self.client.get_tf_flags() & (0x0080 | 0x0020) != 0 {
                return false;
            }
        }

        // ground: return true;
        true
    }

    /// ground: uint8_t TcpSession::missing_in_reassembled(uint8_t dir) const
    /// (tcp_session.cc:1358-1382)
    pub fn missing_in_reassembled(&self, dir: u8) -> u8 {
        // ground: if ( dir & SSN_DIR_FROM_CLIENT )
        if dir & 0x01 != 0 {
            // SSN_DIR_FROM_CLIENT
            // ground: if ( (server.get_tf_flags() & TF_MISSING_PKT)
            //            && (server.get_tf_flags() & TF_MISSING_PREV_PKT) )
            //            return SSN_MISSING_BOTH;
            if self.server.get_tf_flags() & 0x0040 != 0 && self.server.get_tf_flags() & 0x0080 != 0 {
                return 0x03; // SSN_MISSING_BOTH
            }
            // ground: else if ( server.get_tf_flags() & TF_MISSING_PREV_PKT )
            //            return SSN_MISSING_BEFORE;
            else if self.server.get_tf_flags() & 0x0080 != 0 {
                return 0x01; // SSN_MISSING_BEFORE
            }
            // ground: else if ( server.get_tf_flags() & TF_MISSING_PKT )
            //            return SSN_MISSING_AFTER;
            else if self.server.get_tf_flags() & 0x0040 != 0 {
                return 0x02; // SSN_MISSING_AFTER
            }
        }
        // ground: else if ( dir & SSN_DIR_FROM_SERVER )
        else if dir & 0x02 != 0 {
            // SSN_DIR_FROM_SERVER
            // ground: if ( (client.get_tf_flags() & TF_MISSING_PKT)
            //            && (client.get_tf_flags() & TF_MISSING_PREV_PKT) )
            //            return SSN_MISSING_BOTH;
            if self.client.get_tf_flags() & 0x0040 != 0 && self.client.get_tf_flags() & 0x0080 != 0 {
                return 0x03; // SSN_MISSING_BOTH
            }
            // ground: else if ( client.get_tf_flags() & TF_MISSING_PREV_PKT )
            //            return SSN_MISSING_BEFORE;
            else if self.client.get_tf_flags() & 0x0080 != 0 {
                return 0x01; // SSN_MISSING_BEFORE
            }
            // ground: else if ( client.get_tf_flags() & TF_MISSING_PKT )
            //            return SSN_MISSING_AFTER;
            else if self.client.get_tf_flags() & 0x0040 != 0 {
                return 0x02; // SSN_MISSING_AFTER
            }
        }

        // ground: return SSN_MISSING_NONE;
        0x00 // SSN_MISSING_NONE
    }

    /// ground: bool TcpSession::are_packets_missing(uint8_t dir) const
    /// (tcp_session.cc:1384-1398)
    pub fn are_packets_missing(&self, dir: u8) -> bool {
        // ground: if ( dir & SSN_DIR_FROM_CLIENT )
        if dir & 0x01 != 0 {
            // SSN_DIR_FROM_CLIENT
            // ground: if ( server.get_tf_flags() & TF_PKT_MISSED )
            //            return true;
            if self.server.get_tf_flags() & 0x0020 != 0 {
                return true;
            }
        }

        // ground: if ( dir & SSN_DIR_FROM_SERVER )
        if dir & 0x02 != 0 {
            // SSN_DIR_FROM_SERVER
            // ground: if ( client.get_tf_flags() & TF_PKT_MISSED )
            //            return true;
            if self.client.get_tf_flags() & 0x0020 != 0 {
                return true;
            }
        }

        // ground: return false;
        false
    }

    /// ground: void flush_talker(Packet* p, bool final_flush) - tcp_session.cc
    /// Rust: stub - not yet implemented
    pub fn flush_talker(&mut self, _p: *mut crate::protocols::packet::Packet, _final_flush: bool) {
        // ground: flush_tracker(server, p, PKT_FROM_CLIENT, final_flush)
        // or flush_tracker(client, p, PKT_FROM_SERVER, final_flush)
    }

    /// ground: void flush_listener(Packet* p, bool final_flush) - tcp_session.cc
    /// Rust: stub - not yet implemented
    pub fn flush_listener(&mut self, _p: *mut crate::protocols::packet::Packet, _final_flush: bool) {
        // ground: flush_tracker(client, p, PKT_FROM_SERVER, final_flush)
        // or flush_tracker(server, p, PKT_FROM_CLIENT, final_flush)
    }

    /// ground: bool TcpSession::add_alert(Packet* p, uint32_t gid, uint32_t sid)
    /// (tcp_session.cc:1411-1416)
    ///
    /// DEV: ground selects tracker via p->ptrs.ip_api.get_src()->equals(flow->client_ip)
    /// (parser layer, not ported). Rust uses PKT_FROM_CLIENT/PKT_FROM_SERVER flags
    /// (same semantic source, set at decode time).
    pub fn add_alert(&mut self, p: &crate::protocols::packet::Packet, gid: u32, sid: u32) -> bool {
        // ground: TcpStreamTracker& trk = src.equals(client_ip) ? server : client;
        let alerts = if p.is_from_client() {
            &mut self.client.tcp_alerts
        } else {
            &mut self.server.tcp_alerts
        };
        alerts.add_alert(gid, sid)
    }

    /// ground: bool TcpSession::check_alerted(Packet* p, uint32_t gid, uint32_t sid)
    /// (tcp_session.cc:1418-1427)
    ///
    /// DEV: tracker selection via packet flags (see add_alert).
    pub fn check_alerted(&self, p: &crate::protocols::packet::Packet, gid: u32, sid: u32) -> bool {
        // ground: if ( !(p->packet_flags & PKT_REBUILT_STREAM) ) return false;
        // NOTE: ground returns false for NON-rebuilt packets (comment says "only
        // check for alert on wire packet" but the code skips rebuilt). Port faithfully.
        if (p.packet_flags & crate::protocols::packet::PKT_REBUILT_STREAM) == 0 {
            return false;
        }

        let alerts = if p.is_from_client() {
            &self.client.tcp_alerts
        } else {
            &self.server.tcp_alerts
        };
        alerts.check_alerted(gid, sid)
    }

    /// ground: int TcpSession::update_alert(Packet* p, uint32_t gid, uint32_t sid,
    ///         uint32_t event_id, uint32_t event_second)
    /// (tcp_session.cc:1429-1436)
    ///
    /// DEV: tracker selection via packet flags (see add_alert).
    pub fn update_alert(&mut self, p: &crate::protocols::packet::Packet, gid: u32, sid: u32, event_id: u32, event_second: u32) -> i32 {
        let alerts = if p.is_from_client() {
            &mut self.client.tcp_alerts
        } else {
            &mut self.server.tcp_alerts
        };
        alerts.update_alert(gid, sid, event_id, event_second)
    }

    /// ground: void TcpSession::set_extra_data(Packet* p, uint32_t xid)
    /// (tcp_session.cc — set_xtradata_mask leg)
    ///
    /// DEV: ground selects tracker via src IP equals client_ip (parser layer).
    /// Rust uses packet flags (see add_alert).
    pub fn set_extra_data(&mut self, p: &crate::protocols::packet::Packet, xid: u32) {
        let alerts = if p.is_from_client() {
            &mut self.client.tcp_alerts
        } else {
            &mut self.server.tcp_alerts
        };
        // ground: st.tcp_alerts.set_xtradata_mask(st.tcp_alerts.get_xtradata_mask() | BIT(xid));
        alerts.set_xtradata_mask(alerts.get_xtradata_mask() | (1 << xid));
    }

    /// ground: void TcpSession::set_splitter(bool to_server, StreamSplitter* ss);
    /// (tcp_session.cc:1523-1528)
    ///
    /// ground: TcpStreamTracker& trk = to_server ? server : client;
    /// ground: trk.set_splitter(ss);
    pub fn set_splitter(&mut self, to_server: bool, ss: Option<Box<dyn crate::stream::stream_splitter::StreamSplitter>>) {
        // ground: TcpStreamTracker& trk = to_server ? server : client;
        if to_server {
            // ground: trk.set_splitter(ss);
            self.server.set_splitter(ss);
        } else {
            // ground: trk.set_splitter(ss);
            self.client.set_splitter(ss);
        }
    }

    /// ground: StreamSplitter* TcpSession::get_splitter(bool to_server) const;
    /// (tcp_session.cc:1530-1535)
    ///
    /// ground: const TcpStreamTracker& trk = to_server ? server : client;
    /// ground: return trk.get_splitter();
    pub fn get_splitter(&self, to_server: bool) -> Option<&dyn crate::stream::stream_splitter::StreamSplitter> {
        // ground: const TcpStreamTracker& trk = to_server ? server : client;
        let trk = if to_server { &self.server } else { &self.client };
        // ground: return trk.get_splitter();
        trk.get_splitter()
    }

    /// ground: tcp_session.h:129-:130
    /// ```text
    /// void count_stale_packet() override
    /// { tcpStats.stale_packets++; }
    /// ```
    /// The stale-packet peg increment. The ground rides the `Session` virtual
    /// (session.h:85 base no-op; the TCP override increments the thread-local
    /// `tcpStats` global, tcp_module.h:141 / tcp_module.cc:147). The Rust port
    /// rides the tcp_stats.rs seat (`tcp_count_stale_packet`), which is the
    /// ONE-HOME increment face for `tcpStats.stale_packets`. The full `Session`
    /// trait is NOT implemented here (it requires a `flow` back-pointer the
    /// ground `Session` base ctor supplies but `TcpSession` lacks); the
    /// ground-faithful behavior is the peg increment alone.
    pub fn count_stale_packet(&mut self) {
        crate::stream::tcp::tcp_stats::tcp_count_stale_packet();
    }

    /// ground: `void TcpSession::flush_server(Packet* p)` (tcp_session.cc:930-946)
    /// ```text
    /// void TcpSession::flush_server(Packet* p)
    /// {
    ///     if ( !tcp_init )
    ///         return;
    ///     server.set_tf_flags(TF_FORCE_FLUSH);
    ///     // don't flush if rebuilt packet, that would overwrite the packet
    ///     // being processed.
    ///     if ( p->packet_flags & PKT_REBUILT_STREAM )
    ///         return; // We'll check & clear the TF_FORCE_FLUSH next time through
    ///     // Need to convert the addresses to network order
    ///     if ( server.reassembler->flush_stream(p, PKT_FROM_SERVER) )
    ///         server.reassembler->purge_flushed_ackd();
    ///     server.clear_tf_flags(TF_FORCE_FLUSH);
    /// }
    /// ```
    /// DEVIATIONS (documented):
    /// - ground `server.reassembler->flush_stream(...)`/`purge_flushed_ackd()`
    ///   are virtual dispatches on the tracker's reassembler. The Rust
    ///   `TcpStreamTracker` has no reassembler member (tcp_stream_tracker.rs
    ///   "reassembler not ported", and the `Reassembler`/`ReassemblerIps`
    ///   structs are stubs with no `flush_stream`/`purge_flushed_ackd` faces).
    ///   Cold-state posture: `flush_stream` returns 0 in the Rust port, so
    ///   `purge_flushed_ackd` is never called — matching the ground
    ///   `TcpReassemblerIgnore` behavior (tcp_reassembler.h:112-113, :122-123)
    ///   and the ground base `TcpReassembler::flush_stream` (returns 0,
    ///   tcp_reassembler.h:111-112). Recorded on the wiki deviations page.
    pub fn flush_server(&mut self, p: &crate::protocols::packet::Packet) {
        // ground: if ( !tcp_init ) return;
        if !self.tcp_init {
            return;
        }

        // ground: server.set_tf_flags(TF_FORCE_FLUSH);
        self.server.set_tf_flags(
            crate::stream::tcp::tcp_stream_tracker::tf_flags::TF_FORCE_FLUSH,
        );

        // ground: if ( p->packet_flags & PKT_REBUILT_STREAM ) return;
        if p.packet_flags & crate::protocols::packet::PKT_REBUILT_STREAM != 0 {
            // We'll check & clear the TF_FORCE_FLUSH next time through.
            return;
        }

        // ground: if ( server.reassembler->flush_stream(p, PKT_FROM_SERVER) )
        //             server.reassembler->purge_flushed_ackd();
        // DEVIATION: reassembler not ported; flush_stream returns 0 (no-op).
        // purge_flushed_ackd() is therefore never reached.

        // ground: server.clear_tf_flags(TF_FORCE_FLUSH);
        self.server.clear_tf_flags(
            crate::stream::tcp::tcp_stream_tracker::tf_flags::TF_FORCE_FLUSH,
        );
    }

    /// ground: `void TcpSession::flush_client(Packet* p)` (tcp_session.cc:948-963)
    /// ```text
    /// void TcpSession::flush_client(Packet* p)
    /// {
    ///     if ( !tcp_init )
    ///         return;
    ///     client.set_tf_flags(TF_FORCE_FLUSH);
    ///     // If rebuilt packet, don't flush now because we'll overwrite the
    ///     // packet being processed.
    ///     if ( p->packet_flags & PKT_REBUILT_STREAM )
    ///         return; // TF_FORCE_FLUSH checked & cleared next time through
    ///     if ( client.reassembler->flush_stream(p, PKT_FROM_CLIENT) )
    ///         client.reassembler->purge_flushed_ackd();
    /// }
    /// ```
    /// Same reassembler DEVIATION as flush_server above.
    pub fn flush_client(&mut self, p: &crate::protocols::packet::Packet) {
        // ground: if ( !tcp_init ) return;
        if !self.tcp_init {
            return;
        }

        // ground: client.set_tf_flags(TF_FORCE_FLUSH);
        self.client.set_tf_flags(
            crate::stream::tcp::tcp_stream_tracker::tf_flags::TF_FORCE_FLUSH,
        );

        // ground: if ( p->packet_flags & PKT_REBUILT_STREAM ) return;
        if p.packet_flags & crate::protocols::packet::PKT_REBUILT_STREAM != 0 {
            // TF_FORCE_FLUSH checked & cleared next time through.
            return;
        }

        // ground: if ( client.reassembler->flush_stream(p, PKT_FROM_CLIENT) )
        //             client.reassembler->purge_flushed_ackd();
        // DEVIATION: reassembler not ported; flush_stream returns 0 (no-op).

        // NOTE: ground flush_client has NO clear_tf_flags leg (asymmetry with
        // flush_server is ground-faithful: tcp_session.cc:948-963 vs :930-946).
    }

    /// ground: `bool TcpSession::setup(Packet*, bool is_restart)` (tcp_session.cc:115-141)
    /// ```text
    /// bool TcpSession::setup(Packet*, bool is_restart)
    /// {
    ///     client.init_tcp_state(this);
    ///     server.init_tcp_state(this);
    ///     tcp_init = false;
    ///     cleaning = false;
    ///     splitter_init = false;
    ///
    ///     initiator_watermark = 0;
    ///     pkt_action_mask = ACTION_NOTHING;
    ///     ecn = 0;
    ///     ingress_index = egress_index = 0;
    ///     ingress_group = egress_group = 0;
    ///     daq_flags = address_space_id = 0;
    ///
    ///     tcp_config = get_tcp_cfg(flow->ssn_server);
    ///     proxy_cutover_ooo_drop = tcp_config->proxy_mode_ooo_drop;
    ///     flow->set_default_session_timeout(tcp_config->session_timeout, false);
    ///     flow->set_idle_timeout(tcp_config->embryonic_timeout);
    ///     set_os_policy();
    ///
    ///     if ( is_restart )
    ///         tcpStats.created++;
    ///     else
    ///         SESSION_STATS_ADD(tcpStats)
    ///     tcpStats.setups++;
    ///
    ///     return true;
    /// }
    /// ```
    /// # Safety
    /// `flow` must be non-null; the #18b legs that deref it (session-timeout
    /// seeds) are guarded and degrade to no-ops on null.
    ///
    /// # DEVIATIONS (#18b deferred seams — faces absent in Rust)
    /// - `get_tcp_cfg(flow->ssn_server)` (cc:130): the ground face is absent
    ///   in Rust (no `get_tcp_cfg` / TCPConfig seat on the stream side). The
    ///   config derefs read the session's own `tcp_config` seat instead, which
    ///   starts `None` (ground `tcp_config = nullptr`, tcp_session.h:137).
    /// - `set_os_policy()` (cc:135): the normalizer cluster is not ported
    ///   (no `Normalizer` / `normalizer` member on `TcpStreamTracker`).
    /// - `client/server.init_tcp_state(this)` (cc:117-118): the full tracker
    ///   reset is deferred — the Rust `TcpStreamTracker` has no `session`
    ///   back-pointer, no `held_packet` seat, no `seglist`/`reassembler`
    ///   members (tcp_stream_tracker.rs "reassembler not ported"). The scalar
    ///   legs that DO map (tcp_state, tf_flags, mss, wscale, flush_policy,
    ///   order, rst_pkt_sent, seq/wnd counters) are landed below.
    pub unsafe fn setup(&mut self, flow: *mut crate::flow::flow::Flow, is_restart: bool) -> bool {
        // ground cc:117-118: client.init_tcp_state(this); server.init_tcp_state(this);
        // DEVIATION (#18b): full tracker reset deferred; scalar legs only.
        self.client.tcp_state = crate::stream::tcp::tcp_stream_tracker::TcpState::StateNone;
        self.client.tf_flags = 0;
        self.client.mss = 0;
        self.client.wscale = 0;
        self.client.flush_policy = crate::stream::tcp::tcp_stream_tracker::FlushPolicy::Ignore;
        self.client.order = crate::stream::tcp::tcp_stream_tracker::PacketOrder::InSequence as u8;
        self.client.rst_pkt_sent = false;
        self.client.rcv_nxt = 0;
        self.client.rcv_wnd = 0;
        self.client.snd_una = 0;
        self.client.snd_nxt = 0;
        self.client.iss = 0;
        self.client.irs = 0;
        self.client.tcp_alerts.clear();

        self.server.tcp_state = crate::stream::tcp::tcp_stream_tracker::TcpState::Listen;
        self.server.tf_flags = 0;
        self.server.mss = 0;
        self.server.wscale = 0;
        self.server.flush_policy = crate::stream::tcp::tcp_stream_tracker::FlushPolicy::Ignore;
        self.server.order = crate::stream::tcp::tcp_stream_tracker::PacketOrder::InSequence as u8;
        self.server.rst_pkt_sent = false;
        self.server.rcv_nxt = 0;
        self.server.rcv_wnd = 0;
        self.server.snd_una = 0;
        self.server.snd_nxt = 0;
        self.server.iss = 0;
        self.server.irs = 0;
        self.server.tcp_alerts.clear();

        // ground cc:119-121
        self.tcp_init = false;
        self.cleaning = false;
        self.splitter_init = false;

        // ground cc:123-128
        self.initiator_watermark = 0;
        self.pkt_action_mask = crate::stream::tcp::tcp_stream_tracker::ACTION_NOTHING;
        self.ecn = 0;
        self.ingress_index = 0;
        self.egress_index = 0;
        self.ingress_group = 0;
        self.egress_group = 0;
        self.daq_flags = 0;
        self.address_space_id = 0;

        // ground cc:130-134: tcp_config = get_tcp_cfg(flow->ssn_server);
        // proxy_cutover_ooo_drop = tcp_config->proxy_mode_ooo_drop;
        // flow->set_default_session_timeout(...); flow->set_idle_timeout(...);
        // DEVIATION (#18b): get_tcp_cfg face absent; read the session's own
        // tcp_config seat (None cold). The config derefs degrade to no-ops.
        if let Some(cfg) = self.tcp_config.as_ref() {
            self.proxy_cutover_ooo_drop = cfg.proxy_mode_ooo_drop;
            if !flow.is_null() {
                // SAFETY: flow non-null (checked above); the flow outlives the
                // session call (ground cc:132-133 deref flow unconditionally).
                let flow_ref = unsafe { &mut *flow };
                flow_ref.set_default_session_timeout(cfg.session_timeout, false);
                flow_ref.set_idle_timeout(cfg.embryonic_timeout);
            }
        }
        // ground cc:135: set_os_policy(); DEVIATION (#18b): normalizer not ported.

        // ground cc:137-140: stats legs
        crate::stream::tcp::tcp_stats::tcp_setup_stats(is_restart);

        // ground cc:141: return true;
        true
    }

    /// ground: `bool TcpSession::precheck(Packet* p)` (tcp_session.cc:1087-1092)
    /// ```text
    /// bool TcpSession::precheck(Packet* p)
    /// {
    ///     // cleanup_session_if_expired will take care of removing the packet
    ///     // from the held packet queue
    ///     return !cleanup_session_if_expired(p);
    /// }
    /// ```
    /// # Safety
    /// `flow` must be non-null for the expiry predicate to fire; a null flow
    /// degrades to `true` (the cold-posture skip).
    ///
    /// # DEVIATION (#18b)
    /// `cleanup_session_if_expired` (tcp_session.cc:1063-1082) is deferred:
    /// its `clear_session` body and `TcpHAManager::process_deletion` faces are
    /// absent in Rust. Only the `Stream::expired_flow` predicate is wired
    /// (stream_impl.rs `stream_expired_flow`, which itself defers
    /// `StreamExpire`).
    pub unsafe fn precheck(&mut self, flow: *mut crate::flow::flow::Flow, p: *mut crate::protocols::packet::Packet) -> bool {
        // ground cc:1091: return !cleanup_session_if_expired(p);
        // DEVIATION (#18b): only the expired_flow predicate is wired.
        if flow.is_null() || p.is_null() {
            return true; // SAFETY-GUARD: cold-posture skip
        }
        !crate::stream::stream_impl::stream_expired_flow(flow, p)
    }

}

impl Default for TcpSession {
    fn default() -> Self {
        Self::new()
    }
}