// pafng_impl - ported from stream/pafng.cc (315 L)
// Original: 315 lines, md5: 05f1aed9c51d47a63ee439e9468d3451 @ fe29cbe7403a
//
// PAFNG implementation - extended Protocol Analysis Framework for stream
// inspection.
//
// GROUND STRUCTURE (pafng.cc:1-315):
//   ProtocolAwareFlusher::paf_flush - flush logic (ported to pafng.rs)
//   ProtocolAwareFlusher::paf_check - main inspection (ported to pafng.rs)
//
// Deviations:
// - ground uses ThreadLocalPerfStats; the Rust port uses stubs.
// - ground class methods ported as struct methods in pafng.rs.

// Note: ProtocolAwareFlusher is defined in pafng.rs with full implementation.
// This file provides any additional PAFNG-specific functionality.
