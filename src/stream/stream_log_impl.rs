// stream_log - ported from stream/stream_log.cc (410 L)
// Original: 410 lines, md5: e124812d1d4bd573f734a205452cf6fc @ fe29cbe7403a
//
// Stream logging implementation - log stream reassembly events.
//
// Deviations (documented):
// - ground uses TextLog; the Rust port uses the existing TextLog.
// - ground Stream (stream/stream.h) ported separately.
// - ground StreamLog trait (stream_log.h) ported separately.

use crate::stream::stream_log::StreamLog;
use crate::stream::stream::Stream;
use crate::protocols::packet::Packet;
use crate::protocols::tcp_options::TcpOptIterator;

/// stringify_tcp_options - ground: stream_log.cc:96-131
/// Format TCP options for logging.
///
/// DEV-033 layer 6c: the TCP-option walk now goes through the ground-faithful
/// `TcpOption` window (tcp_options.rs). Ground reads `opt.data` (a `uint8_t*`
/// that is null for code <= 1 or len < 2); the twin exposes `data_slice()`.
pub fn stringify_tcp_options(pkt: &Packet) -> String {
    let mut result = String::new();

    // ground :99: create iterator from TCP header. The layer-table face is not
    // yet wired (see tcp_options.rs::new), so the walk is empty until the TCP
    // layer start is carried on the Packet; this preserves the prior
    // no-op behaviour for this face while the -L dump codec-log path (which
    // uses new_with_len) lands the real option printing.
    let tcp_header = std::ptr::null();
    let iter = TcpOptIterator::new(tcp_header, pkt);

    // ground :101-121: iterate over options
    for opt in iter.iter() {
        // ground matches on the TcpOptCode enum; the raw byte is the code.
        match opt.code() {
            3 => {
                // TcpOptCode::Wscale — ground :105-106: output window scale
                // (data[0] = the shift byte)
                let data = opt.data_slice();
                if let Some(&ws_val) = data.first() {
                    result.push_str(&format!("ws {}, ", ws_val));
                }
            }
            2 => {
                // TcpOptCode::Maxseg — ground :108-113: output MSS (two BE bytes)
                let data = opt.data_slice();
                if data.len() >= 2 {
                    let mss = u16::from_be_bytes([data[0], data[1]]);
                    result.push_str(&format!("mss {}, ", mss));
                }
            }
            4 => {
                // TcpOptCode::Sackok — ground :115-116: output SACK OK
                result.push_str("sack OK, ");
            }
            _ => {}
        }
    }

    // ground :123-128: format the output
    if !result.is_empty() {
        result.insert_str(0, "options [");
        result.replace_range(result.len() - 2.., "] ");
    }

    result
}

/// stream_log - ground: stream_log.cc:155-182
/// Log a stream event.
pub fn stream_log(_pkt: &Packet, _msg: &str) {
    // ground :157-159: check which tracing is active
    // Note: PacketTracer methods are on instances, not static
    // For now, use simplified logic - full implementation would check PacketTracer instances

    // ground :164-168: format the message
    // Note: Rust doesn't have va_list, so we just use the message directly

    // ground :170-171: log to packet tracer
    // Note: PacketTracer::log() is an instance method, not static
    // For now, skip - full implementation would use PacketTracer instances

    // ground :173-174: append to DAQ buffer
    // Note: This would require stream_daq_buf management
    // For now, skip - full implementation would use thread-local buffers

    // ground :176-181: log to CBD trace
    // Note: This would require trace_api
    // For now, skip - full implementation would use trace_api
}

/// flow_log - ground: stream_log.cc:184-200
/// Log a flow event.
pub fn flow_log(_msg: &str) {
    // ground :186-187: check if tracing is active
    // Note: PacketTracer methods are on instances, not static
    // For now, use simplified logic

    // ground :189-193: format the message
    // Note: Rust doesn't have va_list, so we just use the message directly

    // ground :195-196: log to packet tracer
    // Note: PacketTracer::log() is an instance method, not static
    // For now, skip - full implementation would use PacketTracer instances

    // ground :198-199: append to DAQ buffer
    // Note: This would require stream_daq_buf management
    // For now, skip - full implementation would use thread-local buffers
}

/// StreamLogImpl - ground: stream_log.cc:40-405 (class StreamLogImpl : public StreamLog)
pub struct StreamLogImpl {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl StreamLogImpl {
    /// ground: StreamLogImpl() { } (stream_log.cc:45)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl StreamLog for StreamLogImpl {
    /// ground: void log(Stream* stream, const uint8_t* data, uint32_t len) (stream_log.cc:50-120)
    fn log(&mut self, _stream: &mut Stream, _data: *const u8, _len: u32) {
        // ground :50-120: stream logging logic
        // Rust: deferred to world shim
    }

    /// ground: void reset() (stream_log.cc:123-130)
    fn reset(&mut self) {
        // ground :123-130: reset logic
        // Rust: deferred to world shim
    }
}

impl Default for StreamLogImpl {
    fn default() -> Self {
        Self::new()
    }
}
