//! `managers/codec_manager.h` (90 L, md5 `f01e7b281eb770e8aa39ae3507cdbe9a`).
//!
//! Factory for Codecs. Runtime support is provided by PacketManager.
//! Ground: `/opt/data/snort3-src/src/managers/codec_manager.h` +
//! `/opt/data/snort3-src/src/managers/codec_manager.cc` (271 L, md5 `8c52b200bcd8e166fbe9772003231679`).
//!
//! Deviations:
//! - `Codec`, `CodecApi`, `Module`, `PacketManager`, `ProfileStats`, `CodecApiWrapper` —
//!   forward-declared in the ground header (:34-:39, :68); folded as raw pointers.
//! - `decodePerfStats` THREAD_LOCAL extern (:43) — not landed (no thread-local home yet).
//! - `s_proto_map` / `s_protocols` static arrays (:71-:72) — not landed (need ProtocolIndex sizing).
//! - `grinder_id` / `grinder` THREAD_LOCAL statics (:74-:75) — not landed.
//! - Inline `get_codec(ProtocolIndex)` (:85-:86, CODEC_TEST-gated) — folded into the stub face.

use std::os::raw::c_void;

/// `CodecManager` (codec_manager.h:45-82).
/// Factory for Codecs.
pub struct CodecManager {
    // Stub: C integration point.
}

impl CodecManager {
    /// `get_interface` (codec_manager.h:53).
    pub fn get_interface(_api: *const c_void) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `get_instance` (codec_manager.h:54).
    pub fn get_instance() -> *mut Self {
        // Stub: C integration point.
        std::ptr::null_mut()
    }

    /// `instantiate` (codec_manager.h:56).
    pub fn instantiate() {
        // Stub: C integration point.
    }

    /// `thread_init` (codec_manager.h:58).
    pub fn thread_init() {
        // Stub: C integration point.
    }

    /// `thread_reinit` (codec_manager.h:59).
    pub fn thread_reinit() {
        // Stub: C integration point.
    }

    /// `thread_term` (codec_manager.h:60).
    pub fn thread_term() {
        // Stub: C integration point.
    }

    /// `dump_plugins` (codec_manager.h:63).
    pub fn dump_plugins() {
        // Stub: C integration point.
    }

    /// `get_grinder` (codec_manager.h:65).
    pub fn get_grinder() -> u8 {
        // Stub: C integration point.
        0
    }

    /// `get_codec` (codec_manager.h:80-81, :85-:86 inline).
    pub fn get_codec(_keyword: *const i8) -> *mut c_void {
        // Stub: C integration point.
        std::ptr::null_mut()
    }
}